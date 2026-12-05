//! Android-root delivery of the already authorized native uninstall transaction.
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};
use voboost_contract::cluster::{Request, RequestKind};
use voboost_contract::domain_core::{domain_operation::verify_qnx_absence, MAX_DOCUMENT_BYTES};
use voboost_qconn::{Error as QconnError, ErrorKind as QconnErrorKind};
use voboost_shared::pw_transport_process::{
    actor::{Actor, Slot},
    VerifiedCode,
};

use crate::cluster_transport::Transport;
type Result<T> = std::result::Result<T, String>;
type DeliveryResult<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Authority {
    schema_version: u32,
    state: String,
    request: Request,
    qnx_public_key: String,
    pair_id: String,
    authority_epoch: String,
    release_manifest_sha256: String,
    catalog_sha256: String,
    android_public_key: String,
    signed_request_hex: String,
}
impl Authority {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 65536 {
            return Err("Cluster removal authority exceeds bound".into());
        }
        let value: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("Cluster removal authority: {e}"))?;
        value.request.validate()?;
        if value.schema_version != 1
            || !matches!(value.state.as_str(), "pending" | "restored")
            || value.request.kind != RequestKind::Uninstall
            || value.request.pair_id != value.pair_id
            || value.request.authority_epoch != value.authority_epoch
            || value.request.catalog_sha256 != value.catalog_sha256
            || value.request.release_manifest_sha256.as_deref()
                != Some(&value.release_manifest_sha256)
        {
            return Err("Cluster removal lacks correlated authority".into());
        }
        let android_key = Self::decode_key(&value.android_public_key)?;
        let signed = hex::decode(&value.signed_request_hex)
            .map_err(|_| "Cluster removal signed request encoding")?;
        let request = Request::verify(&signed, &android_key)?;
        if voboost_contract::domain_core::ascii_json(&request)?
            != voboost_contract::domain_core::ascii_json(&value.request)?
        {
            return Err("Cluster removal signed request differs".into());
        }
        value.key()?;
        Ok(value)
    }
    fn key(&self) -> Result<ed25519_dalek::VerifyingKey> {
        Self::decode_key(&self.qnx_public_key)
    }
    fn decode_key(encoded: &str) -> Result<ed25519_dalek::VerifyingKey> {
        let key: [u8; 32] = hex::decode(encoded)
            .map_err(|_| "Cluster removal key encoding")?
            .try_into()
            .map_err(|_| "Cluster removal key length")?;
        ed25519_dalek::VerifyingKey::from_bytes(&key)
            .map_err(|_| "Cluster removal key invalid".into())
    }
    fn verify(&self, bytes: &[u8]) -> Result<()> {
        if let Some(reason) = native_failure_reason(bytes) {
            return Err(format!("Cluster finalizer rejected removal: {reason}"));
        }
        verify_qnx_absence(bytes, &self.key()?, &self.request)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Input<'a> {
    schema_version: u32,
    bootfile: &'a str,
    transaction_id: &'a str,
    challenge: &'a str,
    receipt_file: &'a str,
}

fn verified_helper(product_sha256: &str) -> Result<Vec<u8>> {
    let manifest = crate::installed_product::load_manifest()?;
    if manifest.digest()? != product_sha256 {
        return Err("Cluster finalizer product changed".into());
    }
    let artifact = manifest.artifact("voboost-cluster-daemon")?;
    if artifact.role != voboost_contract::release::ArtifactRole::QnxDaemon
        || artifact.size == 0
        || artifact.size > crate::config::MAX_NATIVE_EXECUTABLE_BYTES as u64
    {
        return Err("Cluster finalizer role/size differs".into());
    }
    let root = crate::secure_fs::Directory::open(Path::new(crate::config::ROOT_ZONE))
        .map_err(|e| e.to_string())?;
    let mut descriptor = root
        .open_trusted_file(&artifact.file, artifact.size, 0o700)
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(artifact.size as usize);
    descriptor
        .by_ref()
        .take(artifact.size + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    verify_helper(&bytes, artifact.size, &artifact.sha256)?;
    Ok(bytes)
}
fn verify_helper(bytes: &[u8], size: u64, digest: &str) -> Result<()> {
    if bytes.len() as u64 != size
        || crate::trust::sha256_bytes(bytes) != digest
        || !crate::native_binary::verify_appended_signature(
            crate::native_executable_signature::NativeExecutableRole::Daemon,
            bytes,
        )
    {
        return Err("Cluster finalizer installed helper identity/signature differs".into());
    }
    Ok(())
}

trait Remote {
    fn absent(&self, path: &str) -> DeliveryResult<bool>;
    fn read(&self, path: &str, maximum: usize) -> DeliveryResult<Option<Vec<u8>>>;
    fn upload(&self, path: &str, bytes: &[u8], mode: u32) -> DeliveryResult<()>;
    fn rename(&self, from: &str, to: &str) -> DeliveryResult<()>;
    fn receipt(&self, executable: &str, argv: &[&str]) -> DeliveryResult<Vec<u8>>;
    fn reboot(&self) -> DeliveryResult<()>;
    fn wait(&self) -> DeliveryResult<()>;
}

impl Remote for Transport {
    fn absent(&self, path: &str) -> DeliveryResult<bool> {
        self.absent_typed(path).map_err(Failure::from)
    }

    fn read(&self, path: &str, maximum: usize) -> DeliveryResult<Option<Vec<u8>>> {
        match self.read_typed(path, maximum) {
            Err(error) if error.kind() == QconnErrorKind::OpenAbsent => Ok(None),
            result => Ok(Some(result?)),
        }
    }

    fn upload(&self, path: &str, bytes: &[u8], mode: u32) -> DeliveryResult<()> {
        self.upload_typed(path, bytes, mode).map_err(Failure::from)
    }

    fn rename(&self, from: &str, to: &str) -> DeliveryResult<()> {
        self.rename_typed(from, to).map_err(Failure::from)
    }

    fn receipt(&self, executable: &str, argv: &[&str]) -> DeliveryResult<Vec<u8>> {
        self.receipt_typed(executable, argv).map_err(Failure::from)
    }

    fn reboot(&self) -> DeliveryResult<()> {
        self.reboot_typed().map_err(Failure::from)
    }

    fn wait(&self) -> DeliveryResult<()> {
        std::thread::sleep(self.remaining_typed()?.min(Duration::from_millis(200)));
        self.remaining_typed()?;
        Ok(())
    }
}

fn stage_matches(remote: &impl Remote, path: &str, bytes: &[u8]) -> DeliveryResult<bool> {
    match remote.read(path, bytes.len())? {
        Some(existing) if existing == bytes => Ok(true),
        Some(_) => Err("Cluster finalizer canonical stage differs".into()),
        None => Ok(false),
    }
}

fn publish_atomic(remote: &impl Remote, path: &str, bytes: &[u8], mode: u32) -> DeliveryResult<()> {
    // This transaction owns one private upload per artifact. The protected
    // transfer admits only the exact metadata and byte prefix on retry.
    if stage_matches(remote, path, bytes)? {
        return Ok(());
    }
    let temporary = format!("{path}.attempt");
    remote.upload(&temporary, bytes, mode)?;
    if remote.read(&temporary, bytes.len())?.as_deref() != Some(bytes) {
        return Err("Cluster finalizer attempt readback differs".into());
    }
    if stage_matches(remote, path, bytes)? {
        return Ok(());
    }
    remote.rename(&temporary, path)?;
    if remote.read(path, bytes.len())?.as_deref() != Some(bytes) {
        return Err("Cluster finalizer published readback differs".into());
    }
    Ok(())
}

fn exact_json(bytes: &[u8], expected: serde_json::Value) -> DeliveryResult<()> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
        if error.is_eof() {
            Failure::Transport("Cluster finalizer acknowledgement interrupted".into())
        } else {
            Failure::Rejected("Cluster finalizer acknowledgement invalid".into())
        }
    })?;
    if value != expected {
        return Err("Cluster finalizer acknowledgement differs".into());
    }
    Ok(())
}

fn receive(remote: &impl Remote, executable: &str, argv: &[&str]) -> DeliveryResult<Vec<u8>> {
    let bytes = remote.receipt(executable, argv)?;
    if bytes.is_empty() {
        return Err(Failure::Transport(
            "Cluster finalizer closed without a reply".into(),
        ));
    }
    Ok(bytes)
}

fn receive_signed(
    remote: &impl Remote,
    executable: &str,
    argv: &[&str],
) -> DeliveryResult<Vec<u8>> {
    let bytes = receive(remote, executable, argv)?;
    // The direct launcher treats EOF as normal completion. A plausible prefix
    // of the length-delimited signed reply can still have ended prematurely.
    if signed_reply_truncated(&bytes) {
        return Err(Failure::Transport(
            "Cluster signed reply interrupted".into(),
        ));
    }
    Ok(bytes)
}

fn signed_reply_truncated(bytes: &[u8]) -> bool {
    let Some(header) = bytes.first_chunk::<4>() else {
        // The signed envelope is at most 64 KiB, including its framing.
        return bytes.iter().take(2).all(|byte| *byte == 0);
    };
    let size = u32::from_be_bytes(*header) as usize;
    let expected = size.saturating_add(4 + 64);
    if size == 0 || expected > MAX_DOCUMENT_BYTES || bytes.len() >= expected {
        return false;
    }
    let json = &bytes[4..bytes.len().min(4 + size)];
    if !json.is_ascii() || json.first().is_some_and(|byte| *byte != b'{') {
        return false;
    }
    if json.len() == size && !json.ends_with(b"\n") {
        return false;
    }
    match serde_json::from_slice::<serde_json::Value>(json) {
        Ok(_) => true,
        Err(error) => json.len() < size && error.is_eof(),
    }
}

fn cleanup_observed(remote: &impl Remote, directory: &str) -> DeliveryResult<bool> {
    Ok(remote.absent("/var/voboost")? && remote.absent(directory)?)
}

fn wait_after_interruption(remote: &impl Remote, reason: String) -> DeliveryResult<()> {
    remote.wait().map_err(|error| match error {
        Failure::Transport(deadline) if deadline != reason => {
            Failure::Transport(format!("{deadline}; last qconn interruption: {reason}"))
        }
        error => error,
    })
}

fn deliver_with_journal(
    remote: &impl Remote,
    authority: &Authority,
    helper_bytes: &[u8],
    progress: impl Fn(&str),
    retained: Option<&[u8]>,
    retain: impl Fn(&[u8]) -> Result<()>,
) -> DeliveryResult<Vec<u8>> {
    let tx = &authority.request.transaction_id;
    let directory = format!("/var/voboost-finalize-{tx}");
    let helper = format!("{directory}/helper");
    let input = format!("{directory}/input.json");
    let receipt = format!("{directory}/receipt.bin");
    if let Some(bytes) = retained {
        authority.verify(bytes)?;
        // A prior verified receipt does not prove stage cleanup. Both exact
        // roots must independently return remote ENOENT, never generic error.
        if cleanup_observed(remote, &directory)? {
            progress("cluster-remove-cleanup-observed");
            return Ok(bytes.to_vec());
        }
    }
    let input_bytes = voboost_contract::domain_core::ascii_json(&Input {
        schema_version: 1,
        bootfile: "/var/voboost/boot.json",
        transaction_id: tx,
        challenge: &authority.request.challenge,
        receipt_file: &receipt,
    })?;
    // Existing exact stage is authoritative on retry, including after managed root purge.
    // Never overwrite a different stage or infer completion from missing files.
    if !stage_matches(remote, &input, &input_bytes)? {
        progress("cluster-remove-stage");
        let executable = "/var/voboost/bin/voboost-cluster-daemon";
        exact_json(
            &receive(remote, executable, &[executable, "prepare-remove", tx])?,
            serde_json::json!({"schemaVersion":1,"directory":directory}),
        )?;
        // Helper first: a partial stage cannot be mistaken for a complete retry.
        publish_atomic(remote, &helper, helper_bytes, 0o700)?;
        publish_atomic(remote, &input, &input_bytes, 0o600)?;
    }
    if remote.read(&helper, helper_bytes.len())?.as_deref() != Some(helper_bytes) {
        return Err("Cluster finalizer staged helper changed".into());
    }
    let reboot_cluster = || {
        progress("cluster-remove-reboot");
        let interruption = match remote.reboot() {
            Ok(()) => None,
            // A dropped connection can mean that shutdown was dispatched.
            // Retest the finalizer without requesting another reboot.
            Err(Failure::Transport(reason)) => Some(reason),
            Err(error) => return Err(error),
        };
        progress("cluster-remove-new-boot");
        match interruption {
            Some(reason) => wait_after_interruption(remote, reason),
            None => remote.wait(),
        }
    };
    // The appliance may already have rebooted before Android received the
    // preparation report. Let the finalizer decide if a new boot is required.
    let mut rebooted = false;
    let bytes = loop {
        let bytes = match receive_signed(remote, &helper, &[&helper, "uninstall", &input]) {
            Ok(bytes) => bytes,
            Err(Failure::Transport(reason)) if rebooted => {
                wait_after_interruption(remote, reason)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        if native_needs_reboot(&bytes) {
            if !rebooted {
                rebooted = true;
                reboot_cluster()?;
                continue;
            }
        } else if native_failure_reason(&bytes).as_deref() != Some(PROCESS_OBSERVATION_PENDING) {
            authority.verify(&bytes)?;
            break bytes;
        }
        // A process that exits while /proc is being read leaves absence
        // unproved. Retry the signed finalizer in this boot within the same deadline.
        remote.wait()?;
    };
    retain(&bytes)?;
    progress("cluster-remove-final-cleanup");
    let acknowledged = loop {
        match receive(remote, &helper, &[&helper, "finish-remove", tx]) {
            Ok(bytes)
                if native_failure_reason(&bytes).as_deref()
                    == Some(PROCESS_OBSERVATION_PENDING) =>
            {
                remote.wait()?;
            }
            Ok(bytes) => {
                break exact_json(
                    &bytes,
                    serde_json::json!({"schemaVersion":1,"transactionId":tx,"stageAbsent":true}),
                );
            }
            Err(error) => break Err(error),
        }
    };
    match acknowledged {
        Ok(()) => (),
        Err(Failure::Transport(reason)) => {
            // A missing reply can be recovered only after both exact roots
            // independently prove absence. Invalid acknowledgements fail closed.
            let absent = cleanup_observed(remote, &directory)
                .map_err(|error| error.after(&reason, "cleanup observation"))?;
            if !absent {
                return Err(Failure::Transport(reason));
            }
            progress("cluster-remove-cleanup-observed");
        }
        Err(error) => return Err(error),
    }
    Ok(bytes)
}

const PROCESS_OBSERVATION_PENDING: &str = "native uninstall process identity unavailable; retry";

fn native_needs_reboot(bytes: &[u8]) -> bool {
    // qconn EOF does not carry a POSIX exit status. These bytes are never evidence.
    const CLEAN: &str =
        "native uninstall requires independent new kernel boot and absent old RAM identity";
    const SUPERVISOR: &str =
        "native uninstall requires independent new kernel boot after legacy supervisor restoration";
    if let Some(reason) =
        bytes.strip_prefix(b"Voboost native operation failed; no completion claimed: ")
    {
        return std::str::from_utf8(reason).is_ok_and(|reason| {
            matches!(reason.trim_end_matches(['\r', '\n']), CLEAN | SUPERVISOR)
        });
    }
    native_failure_reason(bytes).is_some_and(|reason| matches!(reason.as_str(), CLEAN | SUPERVISOR))
}

fn native_failure_reason(bytes: &[u8]) -> Option<String> {
    if bytes.len() > 4096 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let typed = value["schemaVersion"] == 1
        && value["sequence"]
            .as_u64()
            .is_some_and(|sequence| sequence > 0)
        && value["timestamp"]
            .as_str()
            .is_some_and(|timestamp| !timestamp.is_empty())
        && value["source"]["kind"] == "qnx"
        && value["source"]["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("native:"))
        && value["component"] == "native-entry"
        && value["level"] == "error"
        && value["fields"]
            .as_object()
            .is_some_and(|fields| fields.is_empty());
    if !typed {
        return None;
    }
    let reason = value["message"].as_str()?;
    if reason.is_empty()
        || reason.len() > 512
        || !reason
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    Some(reason.to_owned())
}

#[derive(Debug)]
pub(super) enum Failure {
    Transport(String),
    Rejected(String),
}

impl Failure {
    fn after(mut self, prior: &str, operation: &str) -> Self {
        match &mut self {
            Self::Transport(reason) | Self::Rejected(reason) => {
                *reason = format!("{prior}; {operation}: {reason}");
            }
        }
        self
    }
}

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Self::Rejected(reason)
    }
}

impl From<&str> for Failure {
    fn from(reason: &str) -> Self {
        Self::Rejected(reason.into())
    }
}

impl From<QconnError> for Failure {
    fn from(error: QconnError) -> Self {
        match error.kind() {
            QconnErrorKind::Io(_) => Self::Transport(error.into()),
            _ => Self::Rejected(error.into()),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(reason) | Self::Rejected(reason) => formatter.write_str(reason),
        }
    }
}

fn tls_status_failure(status: i32) -> Failure {
    let reason = format!("Cluster paired transport status {status}");
    match status {
        // AgentPwTransportMain reports these for TCP/IO before or after dispatch.
        -1 | -3 | -4 | -23..=-19 | -17..=-15 => Failure::Transport(reason),
        // The handshake status includes certificate or pin rejection. Explicit
        // credential/configuration errors and unknown statuses also fail closed.
        _ => Failure::Rejected(reason),
    }
}

fn submit(authority: &Authority) -> DeliveryResult<()> {
    const UNINSTALL_REQUEST: u32 = 3;
    static SLOT: Slot = Slot::new();

    let store = super::Store::production();
    let delivery = retry_local_receipt(
        || super::uninstall_bridge::pending_delivery(&store, &authority.request),
        std::thread::sleep,
    )?;
    let generation = crate::generation::GenerationStore::production()
        .active()
        .map_err(|error| format!("load signed Cluster transport: {error}"))?;
    if generation.catalog_sha256 != authority.catalog_sha256 {
        return Err(
            "Cluster transport generation differs from the removal authority"
                .to_string()
                .into(),
        );
    }
    let core = generation.catalog.core;
    let code = VerifiedCode::admit(
        &generation.directory.join(&core.file),
        core.size,
        &core.sha256,
    )
    .map_err(|error| format!("verify signed Cluster transport: {error}"))?;
    let interrupted = |error: std::io::Error| Failure::Transport(error.to_string());
    let actor = Actor::spawn(
        &SLOT,
        Arc::new(code),
        delivery.config,
        Arc::new(AtomicBool::new(false)),
    )
    .map_err(interrupted)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    if let Err(error) = actor
        .integer(UNINSTALL_REQUEST, deadline)
        .and_then(|()| actor.write(&delivery.header, deadline))
        .and_then(|()| actor.write(&delivery.request, deadline))
    {
        // The child can report an invalid credential and close the pipe before
        // reading the request. Prefer the explicit status to the resulting pipe error.
        return Err(match actor.number(deadline) {
            Ok(status) if (status as i32) <= 0 => tls_status_failure(status as i32),
            _ => interrupted(error),
        });
    }
    let size = actor.number(deadline).map_err(interrupted)?;
    if (size as i32) <= 0 {
        return Err(tls_status_failure(size as i32));
    }
    if size as usize > MAX_DOCUMENT_BYTES {
        return Err("Cluster preparation receipt exceeds bound"
            .to_string()
            .into());
    }
    let receipt = actor
        .read_sized(size, MAX_DOCUMENT_BYTES, deadline)
        .map_err(interrupted)?;
    retry_local_receipt(
        || super::uninstall_bridge::import_preparation(&store, &authority.request, &receipt),
        std::thread::sleep,
    )?;
    Ok(())
}

fn submit_or_recover(
    remote: &impl Remote,
    authority: &Authority,
    deliver: impl FnOnce() -> DeliveryResult<()>,
    mut import: impl FnMut(&[u8]) -> Result<()>,
) -> DeliveryResult<()> {
    match deliver() {
        Ok(()) => Ok(()),
        Err(Failure::Transport(reason)) => {
            let daemon = "/var/voboost/bin/voboost-cluster-daemon";
            let receipt = receive_signed(
                remote,
                daemon,
                &[daemon, "recover-remove", &authority.request.transaction_id],
            )
            .map_err(|error| error.after(&reason, "recovery"))?;
            if let Some(error) = native_failure_reason(&receipt) {
                return Err(Failure::Transport(format!("{reason}; recovery: {error}")));
            }
            retry_local_receipt(|| import(&receipt), std::thread::sleep).map_err(Failure::Rejected)
        }
        Err(rejected) => Err(rejected),
    }
}

pub(super) fn run(export: &[u8], progress: impl Fn(&str)) -> DeliveryResult<Vec<u8>> {
    let authority = Authority::parse(export)?;
    let helper = verified_helper(&authority.release_manifest_sha256)?;
    if authority.state == "pending" {
        progress("cluster-remove-submit");
        let recovery = Transport::new(Duration::from_secs(8));
        submit_or_recover(
            &recovery,
            &authority,
            || submit(&authority),
            |receipt| {
                super::uninstall_bridge::import_preparation(
                    &super::Store::production(),
                    &authority.request,
                    receipt,
                )
            },
        )?;
    }
    let remote = Transport::new(Duration::from_secs(180));
    retry_delivery(&remote, || {
        let retained = retry_local_receipt(
            super::uninstall_bridge::read_provisional_production,
            std::thread::sleep,
        )?;
        deliver_with_journal(
            &remote,
            &authority,
            &helper,
            &progress,
            retained.as_deref(),
            |bytes| {
                retry_local_receipt(
                    || super::uninstall_bridge::retain_provisional_production(bytes),
                    std::thread::sleep,
                )
            },
        )
    })
}

fn retry_delivery<T>(
    remote: &impl Remote,
    mut attempt: impl FnMut() -> DeliveryResult<T>,
) -> DeliveryResult<T> {
    loop {
        match attempt() {
            Err(Failure::Transport(reason)) => wait_after_interruption(remote, reason)?,
            result => return result,
        }
    }
}

// Retry only contention on our local receipt journal. Remote operations and
// signature/ownership failures are never replayed by this policy.
fn retry_local_receipt<T>(
    mut operation: impl FnMut() -> Result<T>,
    mut pause: impl FnMut(Duration),
) -> Result<T> {
    for delay in [50, 100, 200, 400, 800, 800, 800, 800] {
        match operation() {
            Err(error) if error == "directory transaction lock deadline" => {
                pause(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    operation()
}

#[cfg(test)]
fn deliver(
    remote: &impl Remote,
    authority: &Authority,
    helper: &[u8],
    progress: impl Fn(&str),
) -> DeliveryResult<Vec<u8>> {
    deliver_with_journal(remote, authority, helper, progress, None, |_| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn established_qconn_read_eof_keeps_uninstall_recoverable() {
        use std::io::Cursor;
        use voboost_qconn::{protected, TypedQconn};

        let path = "/var/voboost-finalize-test/input.json";
        let reply = format!(
            "QCONN\r\nOK\r\n<qconn-file> o:3:8180:4:\"{path}\"\r\n<qconn-file> o:4:4:0\r\nDA"
        );
        let mut wire = TypedQconn::new(Cursor::new(reply), Vec::new());
        wire.begin_file().unwrap();
        let error = protected::read_file_typed(&mut wire, path, 4).unwrap_err();
        assert!(matches!(Failure::from(error), Failure::Transport(_)));
    }

    #[test]
    fn established_qconn_upload_and_launcher_disconnects_remain_recoverable() {
        use std::io::{self, Cursor, Read};
        use voboost_qconn::{protected, TypedQconn};

        let path = "/var/voboost-finalize-test/helper.attempt-1";
        let reply = format!(
            "QCONN\r\nOK\r\n<qconn-file> o:3:81c0:0:\"{path}\"\r\n<qconn-file> o\r\n<qconn-file> o\r\n<qconn-file> o:4:"
        );
        let mut wire = TypedQconn::new(Cursor::new(reply), Vec::new());
        wire.begin_file().unwrap();
        let error = protected::upload_file_typed(&mut wire, path, b"DATA", 0o700, 4).unwrap_err();
        assert!(matches!(Failure::from(error), Failure::Transport(_)));
        assert!(wire.into_parts().1.windows(4).any(|bytes| bytes == b"DATA"));

        struct Reset;
        impl Read for Reset {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::ConnectionReset.into())
            }
        }
        let reply = b"QCONN\r\nOK\r\n<qconn-launcher> OK\r\n<qconn-launcher> OK 123\r\npartial";
        let mut wire = TypedQconn::new(Cursor::new(reply).chain(Reset), Vec::new());
        let error = wire
            .launch_receipt("/var/helper", &["/var/helper", "uninstall"])
            .unwrap_err();
        assert!(matches!(Failure::from(error), Failure::Transport(reason)
            if !reason.contains("partial")));
    }

    #[test]
    fn clean_launcher_eof_in_a_signed_receipt_retries_the_same_stage() {
        use std::io::{Cursor, Read};
        use voboost_qconn::TypedQconn;

        let (authority, receipt) = fixture();
        let ack = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1, "transactionId": authority.request.transaction_id, "stageAbsent": true
        }))
        .unwrap();
        let launcher = b"QCONN\r\nOK\r\n<qconn-launcher> OK\r\n<qconn-launcher> OK 123\r\n";
        for cutoff in [1, 3, 6, receipt.len() - 1] {
            let reader = Cursor::new(launcher).chain(Cursor::new(&receipt[..cutoff]));
            let mut wire = TypedQconn::new(reader, Vec::new());
            let partial = wire
                .launch_receipt("/var/helper", &["/var/helper", "uninstall"])
                .unwrap();
            let remote = staged(
                &authority,
                vec![Ok(partial), Ok(receipt.clone()), Ok(ack.clone())],
            );
            let actual =
                retry_delivery(&remote, || deliver(&remote, &authority, b"helper", |_| {}));
            assert_eq!(actual.unwrap(), receipt);
            assert_eq!(
                *remote.calls.borrow(),
                ["uninstall", "uninstall", "finish-remove"]
            );
        }
    }

    #[test]
    fn protected_read_distinguishes_absence_from_metadata_and_framing_failures() {
        use std::io::{self, Cursor};
        use voboost_qconn::{protected, TypedQconn};

        let path = "/var/voboost-finalize-test/input.json";
        for (response, expected) in [
            (
                "e:2\r\n<qconn-file> ".to_string(),
                QconnErrorKind::OpenAbsent,
            ),
            (
                "e:2\r\n".to_string(),
                QconnErrorKind::Io(io::ErrorKind::UnexpectedEof),
            ),
            ("e:d\r\n<qconn-file> ".to_string(), QconnErrorKind::Rejected),
            ("e:2\r\nwrong-prompt".to_string(), QconnErrorKind::Rejected),
            (
                format!("o:3:81ff:4:\"{path}\"\r\n<qconn-file> "),
                QconnErrorKind::Rejected,
            ),
        ] {
            let response = format!("QCONN\r\nOK\r\n<qconn-file> {response}");
            let mut wire = TypedQconn::new(Cursor::new(response), Vec::new());
            wire.begin_file().unwrap();
            let error = protected::read_file_typed(&mut wire, path, 4).unwrap_err();
            assert_eq!(error.kind(), expected);
        }
    }

    #[test]
    fn cluster_reboot_deadline_preserves_recoverable_delivery() {
        use crate::cluster_transport::TRANSFER_DEADLINE;

        let remote = Transport::new(Duration::ZERO);
        assert!(matches!(
            remote.wait(),
            Err(Failure::Transport(reason)) if reason == TRANSFER_DEADLINE
        ));
    }

    #[test]
    fn explicit_tls_authority_errors_never_allow_uninstall_recovery() {
        for status in [-2, -5, -7, -9, -14, -18, -24, 0] {
            assert!(matches!(tls_status_failure(status), Failure::Rejected(_)));
        }
        for status in [-1, -3, -4, -15, -16, -17, -23] {
            assert!(matches!(tls_status_failure(status), Failure::Transport(_)));
        }
    }

    #[test]
    fn local_receipt_contention_recovers_without_replaying_remote_work() {
        let mut attempts = 0;
        let mut waits = Vec::new();
        let receipt = retry_local_receipt(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err("directory transaction lock deadline".into())
                } else {
                    Ok(b"retained authenticated receipt".to_vec())
                }
            },
            |delay| waits.push(delay),
        )
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(receipt, b"retained authenticated receipt");
        assert_eq!(
            waits,
            [Duration::from_millis(50), Duration::from_millis(100)]
        );
    }

    #[test]
    fn local_receipt_retry_is_bounded_and_rejects_authority_failures_immediately() {
        for reason in [
            "directory transaction lock deadline",
            "provisional receipt lost pairing",
        ] {
            let mut attempts = 0;
            let mut waits = 0;
            let result: Result<()> = retry_local_receipt(
                || {
                    attempts += 1;
                    Err(reason.into())
                },
                |_| waits += 1,
            );
            assert_eq!(result.unwrap_err(), reason);
            assert_eq!(
                (attempts, waits),
                if reason == "directory transaction lock deadline" {
                    (9, 8)
                } else {
                    (1, 0)
                }
            );
        }
    }

    fn fixture() -> (Authority, Vec<u8>) {
        use voboost_contract::domain_catalog::Domain;
        use voboost_contract::domain_core::domain_operation::{
            AbsenceChecks, AbsenceStartup, AuthenticatedReport, DomainOperationReport,
            InstalledEvidence, Operation, Outcome, Phase,
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&[74; 32]);
        let d = "a".repeat(64);
        let request: Request = serde_json::from_value(serde_json::json!({
            "schemaVersion":1,"kind":"uninstall","domain":"cluster","pairId":d,
            "authorityEpoch":d,"transactionId":d,"challenge":d,"catalogSha256":d,
            "closureSha256":d,"releaseManifestSha256":d,"desiredRevision":0,"desiredSha256":d
        }))
        .unwrap();
        let signed_request_hex = hex::encode(request.sign(&key).unwrap());
        let authority = Authority {
            schema_version: 1,
            state: "restored".into(),
            request,
            qnx_public_key: hex::encode(key.verifying_key().as_bytes()),
            pair_id: d.clone(),
            authority_epoch: d.clone(),
            release_manifest_sha256: d.clone(),
            catalog_sha256: d.clone(),
            android_public_key: hex::encode(key.verifying_key().as_bytes()),
            signed_request_hex,
        };
        let report = AuthenticatedReport {
            schema_version: 1,
            pair_id: d.clone(),
            authority_epoch: d.clone(),
            challenge: d.clone(),
            report: DomainOperationReport {
                schema_version: 2,
                domain: Domain::Cluster,
                operation: Operation::Uninstall,
                phase: Phase::Complete,
                outcome: Outcome::Completed,
                transaction_id: d.clone(),
                release_manifest_sha256: d.clone(),
                catalog_sha256: d.clone(),
                generation_id: None,
                desired_revision: 0,
                desired_sha256: d.clone(),
                boot_id: Some("new-kernel".into()),
                daemon_epoch: Some(d.clone()),
                installed_evidence: Some(InstalledEvidence::QnxAbsence {
                    startup: AbsenceStartup {
                        path: "/scripts/startup_cluster.sh".into(),
                        original_sha256: "b".repeat(64),
                        restored_sha256: "b".repeat(64),
                    },
                    checks: AbsenceChecks {
                        daemon_process_absent: true,
                        autostart_removed: true,
                        native_payload_absent: true,
                        persistent_state_absent: true,
                    },
                    proof_sha256: d,
                }),
            },
        };
        (authority, report.sign(&key).unwrap())
    }
    struct Fake {
        files: RefCell<BTreeMap<String, Vec<u8>>>,
        replies: RefCell<VecDeque<DeliveryResult<Vec<u8>>>>,
        calls: RefCell<Vec<String>>,
        expired: bool,
        fail_write: std::cell::Cell<bool>,
        fail_rename_ack: std::cell::Cell<bool>,
        purge_when_finishing: bool,
        fail_absence: std::cell::Cell<bool>,
        fail_read: std::cell::Cell<bool>,
    }
    impl Remote for Fake {
        fn absent(&self, path: &str) -> DeliveryResult<bool> {
            if self.fail_absence.get() {
                return Err(Failure::Transport("qconn EOF is not ENOENT".into()));
            }
            Ok(!self
                .files
                .borrow()
                .keys()
                .any(|name| name == path || name.starts_with(&format!("{path}/"))))
        }
        fn read(&self, path: &str, _maximum: usize) -> DeliveryResult<Option<Vec<u8>>> {
            if self.fail_read.get() {
                return Err("invalid mode or oversized file".into());
            }
            Ok(self.files.borrow().get(path).cloned())
        }
        fn upload(&self, path: &str, bytes: &[u8], _mode: u32) -> DeliveryResult<()> {
            let mut files = self.files.borrow_mut();
            if files
                .get(path)
                .is_some_and(|existing| !bytes.starts_with(existing))
            {
                return Err("foreign upload prefix".into());
            }
            if self.fail_write.replace(false) {
                files.insert(path.into(), bytes[..bytes.len() / 2].to_vec());
                return Err(Failure::Transport("network interrupted mid-write".into()));
            }
            files.insert(path.into(), bytes.into());
            Ok(())
        }
        fn rename(&self, from: &str, to: &str) -> DeliveryResult<()> {
            let mut files = self.files.borrow_mut();
            let bytes = files.remove(from).ok_or("temporary missing")?;
            files.insert(to.into(), bytes);
            if self.fail_rename_ack.replace(false) {
                let mut wire = voboost_qconn::TypedQconn::new(
                    std::io::Cursor::new(b"o\r\n<qconn-file>"),
                    Vec::new(),
                );
                return wire.rename(from, to).map_err(Failure::from);
            }
            Ok(())
        }
        fn receipt(&self, _executable: &str, argv: &[&str]) -> DeliveryResult<Vec<u8>> {
            self.calls.borrow_mut().push(argv[1].into());
            if self.purge_when_finishing && argv[1] == "finish-remove" {
                self.files.borrow_mut().clear();
            }
            self.replies
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err(Failure::Transport("EOF".into())))
        }
        fn reboot(&self) -> DeliveryResult<()> {
            self.calls.borrow_mut().push("reboot".into());
            Ok(())
        }
        fn wait(&self) -> DeliveryResult<()> {
            if self.expired {
                Err(Failure::Transport("deadline".into()))
            } else {
                Ok(())
            }
        }
    }
    fn staged(authority: &Authority, replies: Vec<DeliveryResult<Vec<u8>>>) -> Fake {
        let directory = format!("/var/voboost-finalize-{}", authority.request.transaction_id);
        let receipt = format!("{directory}/receipt.bin");
        let input = voboost_contract::domain_core::ascii_json(&Input {
            schema_version: 1,
            bootfile: "/var/voboost/boot.json",
            transaction_id: &authority.request.transaction_id,
            challenge: &authority.request.challenge,
            receipt_file: &receipt,
        })
        .unwrap();
        Fake {
            files: RefCell::new(BTreeMap::from([
                (format!("{directory}/input.json"), input),
                (format!("{directory}/helper"), b"helper".to_vec()),
            ])),
            replies: RefCell::new(replies.into()),
            calls: RefCell::new(Vec::new()),
            expired: false,
            fail_write: std::cell::Cell::new(false),
            fail_rename_ack: std::cell::Cell::new(false),
            purge_when_finishing: false,
            fail_absence: std::cell::Cell::new(false),
            fail_read: std::cell::Cell::new(false),
        }
    }
    #[test]
    fn interrupted_publish_keeps_one_attempt_until_exact_publication() {
        let (authority, _) = fixture();
        for (path, mode) in [
            ("/var/voboost-finalize-test/helper", 0o700),
            ("/var/voboost-finalize-test/input.json", 0o600),
        ] {
            let remote = staged(&authority, vec![]);
            for _ in 0..3 {
                remote.fail_write.set(true);
                assert!(matches!(
                    publish_atomic(&remote, path, b"complete bytes", mode),
                    Err(Failure::Transport(_))
                ));
                let files = remote.files.borrow();
                assert!(!files.contains_key(path));
                assert_eq!(
                    files.keys().filter(|name| name.starts_with(path)).count(),
                    1
                );
            }
            publish_atomic(&remote, path, b"complete bytes", mode).unwrap();
            let files = remote.files.borrow();
            assert_eq!(files.get(path).unwrap(), b"complete bytes");
            assert_eq!(
                files.keys().filter(|name| name.starts_with(path)).count(),
                1
            );
        }
    }

    #[test]
    fn canonical_readback_recovers_lost_rename_ack_without_republishing() {
        let (authority, _) = fixture();
        let remote = staged(&authority, vec![]);
        let path = "/var/voboost-finalize-test/helper";
        remote.fail_rename_ack.set(true);
        let mut attempts = 0;
        retry_delivery(&remote, || {
            attempts += 1;
            publish_atomic(&remote, path, b"complete bytes", 0o700)
        })
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(remote.files.borrow().get(path).unwrap(), b"complete bytes");
        assert_eq!(
            remote
                .files
                .borrow()
                .keys()
                .filter(|name| name.starts_with(path))
                .count(),
            1
        );
    }
    #[test]
    fn atomic_publish_never_overwrites_different_canonical_file() {
        let (authority, _) = fixture();
        let remote = staged(&authority, vec![]);
        let path = "/var/voboost-finalize-test/helper";
        remote
            .files
            .borrow_mut()
            .insert(path.into(), b"foreign valid file".to_vec());
        assert!(publish_atomic(&remote, path, b"complete bytes", 0o700).is_err());
        assert_eq!(
            remote.files.borrow().get(path).unwrap(),
            b"foreign valid file"
        );
    }
    #[test]
    fn unreadable_canonical_is_never_treated_as_absent_or_overwritten() {
        let (authority, _) = fixture();
        let remote = staged(&authority, vec![]);
        let path = "/var/voboost-finalize-test/helper";
        remote
            .files
            .borrow_mut()
            .insert(path.into(), b"foreign oversized bytes".to_vec());
        remote.fail_read.set(true);
        assert!(publish_atomic(&remote, path, b"new", 0o700).is_err());
        assert_eq!(
            remote.files.borrow().get(path).unwrap(),
            b"foreign oversized bytes"
        );
        remote.fail_absence.set(true);
        assert!(publish_atomic(&remote, path, b"new", 0o700).is_err());
        assert_eq!(
            remote.files.borrow().get(path).unwrap(),
            b"foreign oversized bytes"
        );
    }
    #[test]
    fn malformed_authority_and_modified_helper_are_rejected() {
        assert!(Authority::parse(b"{}").is_err());
        assert!(verify_helper(b"modified", 8, &crate::trust::sha256_bytes(b"modified")).is_err());
        assert!(verify_helper(b"modified", 9, &crate::trust::sha256_bytes(b"modified")).is_err());
    }
    #[test]
    fn finalizer_admits_only_the_exact_signed_android_request() {
        let (authority, _) = fixture();
        let mut export = serde_json::json!({
            "schemaVersion":1,"state":"restored","request":authority.request,
            "qnxPublicKey":authority.qnx_public_key,"pairId":authority.pair_id,
            "authorityEpoch":authority.authority_epoch,
            "releaseManifestSha256":authority.release_manifest_sha256,
            "catalogSha256":authority.catalog_sha256,
            "androidPublicKey":authority.android_public_key,
            "signedRequestHex":authority.signed_request_hex
        });
        assert!(Authority::parse(&serde_json::to_vec(&export).unwrap()).is_ok());
        export["request"]["challenge"] = serde_json::json!("b".repeat(64));
        assert!(Authority::parse(&serde_json::to_vec(&export).unwrap()).is_err());
    }
    #[test]
    fn transport_interruption_reads_the_same_preparation_and_requires_authentication() {
        let (authority, _) = fixture();
        for valid in [true, false] {
            let remote = staged(&authority, vec![Ok(b"retained receipt".to_vec())]);
            let result = submit_or_recover(
                &remote,
                &authority,
                || Err(Failure::Transport("lost mTLS response".into())),
                |bytes| {
                    assert_eq!(bytes, b"retained receipt");
                    if valid {
                        Ok(())
                    } else {
                        Err("signed request correlation".into())
                    }
                },
            );
            assert_eq!(result.is_ok(), valid);
            assert_eq!(*remote.calls.borrow(), vec!["recover-remove"]);
        }
        let remote = staged(&authority, vec![]);
        let result = submit_or_recover(
            &remote,
            &authority,
            || Err(Failure::Rejected("wrong local authority".into())),
            |_| panic!("rejected authority cannot invoke recovery"),
        );
        assert!(matches!(result, Err(Failure::Rejected(_))));
        assert!(remote.calls.borrow().is_empty());
    }

    #[test]
    fn recovered_preparation_retries_local_contention_without_repeating_remote_work() {
        let (authority, _) = fixture();
        let remote = staged(&authority, vec![Ok(b"retained receipt".to_vec())]);
        let mut submissions = 0;
        let mut imports = 0;
        let result = submit_or_recover(
            &remote,
            &authority,
            || {
                submissions += 1;
                Err(Failure::Transport("lost mTLS response".into()))
            },
            |bytes| {
                assert_eq!(bytes, b"retained receipt");
                imports += 1;
                if imports == 1 {
                    Err("directory transaction lock deadline".into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_ok());
        assert_eq!(submissions, 1);
        assert_eq!(imports, 2);
        assert_eq!(*remote.calls.borrow(), ["recover-remove"]);
    }

    #[test]
    fn lost_preparation_reply_after_qnx_reboot_does_not_reboot_again() {
        let (authority, receipt) = fixture();
        let remote = staged(&authority, vec![
            Ok(serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 1, "directory": format!("/var/voboost-finalize-{}", authority.request.transaction_id)
            })).unwrap()),
            Ok(receipt.clone()),
            Ok(serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 1, "transactionId": authority.request.transaction_id, "stageAbsent": true
            })).unwrap()),
        ]);
        remote.files.borrow_mut().clear();
        assert_eq!(
            deliver(&remote, &authority, b"helper", |_| {}).unwrap(),
            receipt
        );
        assert_eq!(
            *remote.calls.borrow(),
            vec!["prepare-remove", "uninstall", "finish-remove"]
        );
    }

    #[test]
    fn stage_ack_must_be_exact_and_complete() {
        let expected =
            serde_json::json!({"schemaVersion":1,"transactionId":"a","stageAbsent":true});
        assert!(exact_json(
            br#"{"schemaVersion":1,"transactionId":"a","stageAbsent":false}"#,
            expected.clone()
        )
        .is_err());
        assert!(exact_json(b"", expected.clone()).is_err());
        assert!(exact_json(
            br#"{"schemaVersion":1,"transactionId":"a","stageAbsent":true,"extra":1}"#,
            expected.clone()
        )
        .is_err());
        assert!(exact_json(
            br#"{"schemaVersion":1,"transactionId":"a","stageAbsent":true}"#,
            expected
        )
        .is_ok());
    }
    #[test]
    fn retained_stage_resumes_after_managed_root_is_gone_without_reboot() {
        let (authority, receipt) = fixture();
        let ack=serde_json::to_vec(&serde_json::json!({"schemaVersion":1,"transactionId":authority.request.transaction_id,"stageAbsent":true})).unwrap();
        let remote = staged(&authority, vec![Ok(receipt.clone()), Ok(ack)]);
        assert_eq!(
            deliver(&remote, &authority, b"helper", |_| {}).unwrap(),
            receipt
        );
        assert_eq!(*remote.calls.borrow(), vec!["uninstall", "finish-remove"]);
    }
    #[test]
    fn receipt_alone_never_completes_when_finish_ack_is_lost() {
        let (authority, receipt) = fixture();
        let remote = staged(
            &authority,
            vec![
                Ok(receipt),
                Err(Failure::Transport("EOF before ACK".into())),
            ],
        );
        assert!(deliver(&remote, &authority, b"helper", |_| {}).is_err());
    }
    #[test]
    fn cleanup_recovers_only_interrupted_acknowledgement_with_retained_proof_and_absence() {
        let (authority, receipt) = fixture();
        let wrong_ack = serde_json::json!({
            "schemaVersion":1,
            "transactionId":authority.request.transaction_id,
            "stageAbsent":false,
        });
        for (reply, recoverable) in [
            (br#"{"schemaVersion":1,"transactionId":"#.to_vec(), true),
            (serde_json::to_vec(&wrong_ack).unwrap(), false),
        ] {
            let mut remote = staged(&authority, vec![Ok(receipt.clone()), Ok(reply)]);
            remote.purge_when_finishing = true;
            let retained = std::cell::Cell::new(false);
            let result = deliver_with_journal(
                &remote,
                &authority,
                b"helper",
                |_| {},
                None,
                |bytes| {
                    assert_eq!(bytes, receipt);
                    assert_eq!(*remote.calls.borrow(), ["uninstall"]);
                    retained.set(true);
                    Ok(())
                },
            );
            assert!(retained.get());
            assert!(remote.files.borrow().is_empty());
            if recoverable {
                assert_eq!(result.unwrap(), receipt);
            } else {
                assert!(matches!(result, Err(Failure::Rejected(_))));
            }
        }
    }
    #[test]
    fn durable_receipt_resumes_after_lost_ack_only_when_both_roots_absent() {
        let (authority, receipt) = fixture();
        let remote = staged(&authority, vec![]);
        remote.files.borrow_mut().clear();
        assert_eq!(
            deliver_with_journal(
                &remote,
                &authority,
                b"helper",
                |_| {},
                Some(&receipt),
                |_| panic!("already retained")
            )
            .unwrap(),
            receipt
        );
        assert!(remote.calls.borrow().is_empty());
        remote
            .files
            .borrow_mut()
            .insert("/var/voboost/remnant".into(), vec![]);
        assert!(deliver_with_journal(
            &remote,
            &authority,
            b"helper",
            |_| {},
            Some(&receipt),
            |_| Ok(())
        )
        .is_err());
    }
    #[test]
    fn provisional_write_failure_prevents_destructive_stage_cleanup() {
        let (authority, receipt) = fixture();
        let remote = staged(&authority, vec![Ok(receipt)]);
        assert!(deliver_with_journal(
            &remote,
            &authority,
            b"helper",
            |_| {},
            None,
            |_| Err("disk full".into())
        )
        .is_err());
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
    }
    #[test]
    fn forged_retained_receipt_cannot_infer_absence() {
        let (authority, mut receipt) = fixture();
        *receipt.last_mut().unwrap() ^= 1;
        let remote = staged(&authority, vec![]);
        remote.files.borrow_mut().clear();
        assert!(deliver_with_journal(
            &remote,
            &authority,
            b"helper",
            |_| {},
            Some(&receipt),
            |_| Ok(())
        )
        .is_err());
        assert!(remote.calls.borrow().is_empty());
    }
    #[test]
    fn retained_receipt_never_turns_absence_transport_error_into_completion() {
        let (authority, receipt) = fixture();
        let remote = staged(&authority, vec![]);
        remote.files.borrow_mut().clear();
        remote.fail_absence.set(true);
        assert!(deliver_with_journal(
            &remote,
            &authority,
            b"helper",
            |_| {},
            Some(&receipt),
            |_| Ok(())
        )
        .is_err());
        assert!(remote.calls.borrow().is_empty());
    }
    #[test]
    fn forged_receipt_never_reaches_finish_and_changed_helper_never_executes() {
        let (authority, mut receipt) = fixture();
        *receipt.last_mut().unwrap() ^= 1;
        let remote = staged(&authority, vec![Ok(receipt)]);
        assert!(deliver(&remote, &authority, b"helper", |_| {}).is_err());
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
        let remote = staged(&authority, vec![]);
        assert!(deliver(&remote, &authority, b"changed", |_| {}).is_err());
        assert!(remote.calls.borrow().is_empty());
    }
    #[test]
    fn native_old_kernel_failure_is_not_receipt_and_deadline_is_terminal() {
        let (authority, _) = fixture();
        let diagnostic = serde_json::json!({
            "schemaVersion":1,"sequence":1,"timestamp":"2026-11-10T12:00:00Z",
            "source":{"kind":"qnx","id":"native:14"},"component":"native-entry","level":"error",
            "message":"native uninstall requires independent new kernel boot and absent old RAM identity",
            "fields":{}
        });
        let mut remote = staged(
            &authority,
            vec![Ok(serde_json::to_vec(&diagnostic).unwrap())],
        );
        remote.expired = true;
        assert!(deliver(&remote, &authority, b"helper", |_| {})
            .unwrap_err()
            .to_string()
            .contains("deadline"));
        assert_eq!(*remote.calls.borrow(), vec!["uninstall", "reboot"]);
    }

    fn native_error(message: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion":1,"sequence":1,"timestamp":"2026-11-21T16:24:59Z",
            "source":{"kind":"qnx","id":"native:14"},"component":"native-entry","level":"error",
            "message":message,"fields":{}
        }))
        .unwrap()
    }

    #[test]
    fn process_observation_recovers_in_the_same_boot_before_cleanup() {
        let (authority, receipt) = fixture();
        let ack = serde_json::json!({
            "schemaVersion": 1,
            "transactionId": authority.request.transaction_id,
            "stageAbsent": true
        });
        let remote = staged(
            &authority,
            vec![
                Ok(native_error(PROCESS_OBSERVATION_PENDING)),
                Ok(receipt.clone()),
                Ok(serde_json::to_vec(&ack).unwrap()),
            ],
        );
        assert_eq!(
            deliver(&remote, &authority, b"helper", |_| {}).unwrap(),
            receipt
        );
        assert_eq!(
            *remote.calls.borrow(),
            vec!["uninstall", "uninstall", "finish-remove"]
        );
    }

    #[test]
    fn process_observation_deadline_never_authorizes_cleanup_or_reboot() {
        let (authority, _) = fixture();
        let mut remote = staged(
            &authority,
            vec![Ok(native_error(PROCESS_OBSERVATION_PENDING))],
        );
        remote.expired = true;
        assert_eq!(
            deliver(&remote, &authority, b"helper", |_| {})
                .unwrap_err()
                .to_string(),
            "deadline"
        );
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
    }

    #[test]
    fn new_boot_reconnect_and_process_race_preserve_the_single_reboot() {
        let (authority, receipt) = fixture();
        let old_boot = native_error(
            "native uninstall requires independent new kernel boot and absent old RAM identity",
        );
        let ack = serde_json::json!({
            "schemaVersion": 1,
            "transactionId": authority.request.transaction_id,
            "stageAbsent": true
        });
        let remote = staged(
            &authority,
            vec![
                Ok(old_boot),
                Err(Failure::Transport(
                    "Cluster qconn connect: timed out".into(),
                )),
                Ok(native_error(PROCESS_OBSERVATION_PENDING)),
                Ok(receipt.clone()),
                Ok(native_error(PROCESS_OBSERVATION_PENDING)),
                Ok(serde_json::to_vec(&ack).unwrap()),
            ],
        );
        let retained = std::cell::Cell::new(false);
        let actual = deliver_with_journal(
            &remote,
            &authority,
            b"helper",
            |_| {},
            None,
            |bytes| {
                assert_eq!(bytes, receipt);
                assert!(!retained.replace(true));
                assert!(!remote
                    .calls
                    .borrow()
                    .iter()
                    .any(|call| call == "finish-remove"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(actual, receipt);
        assert!(retained.get());
        assert_eq!(
            *remote.calls.borrow(),
            vec![
                "uninstall",
                "reboot",
                "uninstall",
                "uninstall",
                "uninstall",
                "finish-remove",
                "finish-remove"
            ]
        );
    }

    #[test]
    fn unrelated_native_error_does_not_reboot_cluster() {
        let (authority, _) = fixture();
        let diagnostic = serde_json::json!({
            "schemaVersion":1,"sequence":1,"timestamp":"2026-11-10T12:00:00Z",
            "source":{"kind":"qnx","id":"native:14"},"component":"native-entry","level":"error",
            "message":"native uninstall authority differs","fields":{}
        });
        let remote = staged(
            &authority,
            vec![Ok(serde_json::to_vec(&diagnostic).unwrap())],
        );
        assert!(deliver(&remote, &authority, b"helper", |_| {}).is_err());
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
    }

    #[test]
    fn connection_loss_while_observing_a_retained_stage_does_not_authorize_reboot() {
        let (authority, _) = fixture();
        let remote = staged(
            &authority,
            vec![Err(Failure::Transport(
                "Cluster qconn connect: timed out".into(),
            ))],
        );
        assert!(deliver(&remote, &authority, b"helper", |_| {}).is_err());
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
    }

    #[test]
    fn empty_retained_stage_output_does_not_authorize_reboot_or_cleanup() {
        let (authority, _) = fixture();
        let mut remote = staged(&authority, vec![Ok(vec![])]);
        remote.expired = true;
        assert!(deliver(&remote, &authority, b"helper", |_| {}).is_err());
        assert_eq!(*remote.calls.borrow(), vec!["uninstall"]);
        assert!(!native_needs_reboot(b""));
    }
}
