//! Continue a paired product update from the retained Android transaction.

use crate::{cluster_control, cluster_transport::Transport, secure_fs::Directory};
use ed25519_dalek::VerifyingKey;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use voboost_contract::{
    domain_core::{
        qnx_update::{Release, UpdateReceipt, UpdateRequest},
        MAX_DOCUMENT_BYTES,
    },
    release::{Manifest, MANIFEST_NAME, MANIFEST_SIGNATURE_NAME, MAX_MANIFEST_BYTES},
};
use voboost_qconn::bootstrap::Transport as _;

pub(super) const REQUEST: &str = "qnx-update-request.bin";
pub(super) const RECEIPT: &str = "qnx-update-active.bin";
pub(super) const REBOOT: &str = "qnx-update-reboot";
pub(super) const TERMINAL: &str = "product-update-qnx.bin";
const QNX_HELPER: &str = "voboost-cluster-daemon";
const MODE: u32 = 0o600;
static WORKING: AtomicBool = AtomicBool::new(false);

fn read_optional(dir: &Directory, name: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
    match dir.read_trusted(name, limit, MODE) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn release(manifest: &Manifest) -> Result<Release, String> {
    Ok(Release {
        manifest: manifest.digest()?,
        catalog: manifest.agent_catalog_sha256()?.into(),
    })
}

pub(super) fn continue_update(
    recovery: &Directory,
    complete: &Directory,
    candidate: &Manifest,
    transaction: &str,
    previous: impl FnOnce() -> Result<Manifest, String>,
) -> Result<bool, String> {
    // The host product tests exercise unpaired operation recovery only. All
    // production paired claims are checked with the provisioned device keys.
    if cfg!(test) {
        return Ok(true);
    }
    let Some((pair, signer)) = cluster_control::Store::production().update_pairing()? else {
        return Ok(true);
    };
    let qnx = hex::decode(&pair.qnx_public_key)
        .ok()
        .and_then(|value| <[u8; 32]>::try_from(value).ok())
        .and_then(|value| VerifyingKey::from_bytes(&value).ok())
        .ok_or("QNX update verification key invalid")?;
    let mut current = UpdateRequest {
        schema_version: 1,
        pair_id: pair.pair_id,
        authority_epoch: pair.authority_epoch,
        transaction_id: transaction.into(),
        challenge: String::new(),
        previous: release(&previous()?)?,
        candidate: release(candidate)?,
    };
    let envelope = match read_optional(recovery, REQUEST, MAX_DOCUMENT_BYTES)? {
        Some(bytes) => {
            let retained = UpdateRequest::verify(&bytes, &signer.verifying_key())?;
            current.challenge = retained.challenge.clone();
            if current != retained {
                return Err("retained QNX update request differs from Android WAL".into());
            }
            bytes
        }
        None => {
            current.challenge = cluster_control::random_id()?;
            let bytes = current.sign(&signer)?;
            recovery
                .write_atomic(REQUEST, &bytes, MODE)
                .map_err(|e| e.to_string())?;
            bytes
        }
    };
    if let Some(bytes) = read_optional(recovery, RECEIPT, MAX_DOCUMENT_BYTES)? {
        return Ok(UpdateReceipt::verify(&bytes, &qnx, &current)?.active());
    }
    // CLI processes can persist admission, but only the singleton resident
    // drives qconn. It resumes from the same signed request on every restart.
    if std::env::args_os().len() != 1 || WORKING.load(Ordering::Acquire) {
        return Ok(false);
    }
    let recovery = recovery.try_clone().map_err(|error| error.to_string())?;
    let complete = complete.try_clone().map_err(|error| error.to_string())?;
    let candidate = candidate.clone();
    if WORKING.swap(true, Ordering::AcqRel) {
        return Ok(false);
    }
    let spawned = std::thread::Builder::new()
        .name("cluster-update".into())
        .spawn(move || {
            if let Err(error) =
                continue_remote(&recovery, &complete, &candidate, &current, &envelope, &qnx)
            {
                crate::log::err("cluster.update", &format!("paired update pending: {error}"));
            }
            WORKING.store(false, Ordering::Release);
        });
    if let Err(error) = spawned {
        WORKING.store(false, Ordering::Release);
        return Err(format!("start QNX release update worker: {error}"));
    }
    Ok(false)
}

pub(super) fn archive_terminal(root: &Directory, recovery: &Directory) -> Result<(), String> {
    let received = read_optional(recovery, RECEIPT, MAX_DOCUMENT_BYTES)?;
    if let Some(bytes) = received {
        return root
            .write_atomic(TERMINAL, &bytes, MODE)
            .map_err(|e| e.to_string());
    }
    if read_optional(recovery, REQUEST, MAX_DOCUMENT_BYTES)?.is_some() {
        return Err(
            "paired product update cannot archive a terminal without active QNX evidence".into(),
        );
    }
    Ok(())
}

fn continue_remote(
    recovery: &Directory,
    complete: &Directory,
    manifest: &Manifest,
    request: &UpdateRequest,
    envelope: &[u8],
    qnx: &VerifyingKey,
) -> Result<bool, String> {
    let transaction = &request.transaction_id;
    let helper = format!("/var/voboost-bootstrap-{transaction}");
    let directory = format!("/var/voboost/install/transactions/{transaction}");
    let active = format!("{directory}/update-active.bin");
    let committed = format!("{directory}/update-committed.bin");
    let mut transport = Transport::new(Duration::from_secs(60));
    if !transport.absent(&active)? {
        let bytes = transport.read(&active, MAX_DOCUMENT_BYTES)?;
        let receipt = UpdateReceipt::verify(&bytes, qnx, request)?;
        let Some(epoch) = receipt.daemon_epoch.as_deref() else {
            return Err("QNX active receipt lacks daemon evidence".into());
        };
        if !voboost_qconn::bootstrap::confirm_installed_service(
            &mut transport,
            &request.pair_id,
            &receipt.boot,
            epoch,
        )? {
            return Ok(false);
        }
        if !transport.absent(&helper)? {
            let image = qnx_payload(complete, manifest, QNX_HELPER)?;
            voboost_qconn::bootstrap::retire_bootstrap_helper(&mut transport, &helper, &image)?;
        }
        recovery
            .write_atomic(RECEIPT, &bytes, MODE)
            .map_err(|e| e.to_string())?;
        return Ok(true);
    }
    if transport.absent(&committed)? {
        transport.protect_bootstrap_staging()?;
        let image = qnx_payload(complete, manifest, QNX_HELPER)?;
        if !crate::native_binary::verify_appended_signature(
            crate::native_executable_signature::NativeExecutableRole::Daemon,
            &image,
        ) {
            return Err("candidate QNX helper role signature rejected".into());
        }
        voboost_qconn::bootstrap::Transport::upload(&mut transport, &helper, &image, 0o700)?;
        transport.launch(&helper, &[&helper, "prepare-update", transaction])?;
        voboost_qconn::bootstrap::Transport::upload(
            &mut transport,
            &format!("{directory}/update-request.bin"),
            envelope,
            MODE,
        )?;
        for name in [MANIFEST_NAME, MANIFEST_SIGNATURE_NAME] {
            let bytes = complete
                .read_trusted(name, MAX_MANIFEST_BYTES, MODE)
                .map_err(|e| e.to_string())?;
            voboost_qconn::bootstrap::Transport::upload(
                &mut transport,
                &format!("{directory}/update-source/{name}"),
                &bytes,
                MODE,
            )?;
        }
        for artifact in manifest
            .artifacts
            .iter()
            .filter(|a| a.role.in_qnx_install())
        {
            let bytes = qnx_payload(complete, manifest, &artifact.file)?;
            voboost_qconn::bootstrap::Transport::upload(
                &mut transport,
                &format!("{directory}/update-source/{}", artifact.file),
                &bytes,
                MODE,
            )?;
        }
        // Launcher output is only dispatch. The role-bound file authorizes reboot.
        transport.launch(&helper, &[&helper, "apply-update", transaction])?;
    }
    let bytes = transport.read(&committed, MAX_DOCUMENT_BYTES)?;
    let receipt = UpdateReceipt::verify(&bytes, qnx, request)?;
    if receipt.active() {
        return Err("unexpected active receipt in QNX commit stage".into());
    }
    if current_boot(&mut transport, &request.pair_id)? == receipt.boot {
        request_reboot(recovery, &mut transport)?;
    }
    Ok(false)
}

fn qnx_payload(dir: &Directory, manifest: &Manifest, name: &str) -> Result<Vec<u8>, String> {
    let artifact = manifest.artifact(name)?;
    let size = usize::try_from(artifact.size).map_err(|_| "QNX update artifact too large")?;
    // The complete candidate was verified while the Android operation lease
    // was held. QNX independently verifies the entire signed closure again.
    dir.read_trusted(name, size, MODE)
        .map_err(|e| e.to_string())
}

fn current_boot(transport: &mut Transport, pair: &str) -> Result<String, String> {
    let bytes = transport.read_boot_identity(&format!("/dev/shmem/voboost-boot-{pair}"))?;
    let value = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|value| value.strip_suffix('\n'))
        .filter(|value| voboost_contract::domain_core::digest(value))
        .ok_or("QNX paired boot identity invalid")?;
    Ok(value.into())
}

fn request_reboot(recovery: &Directory, transport: &mut Transport) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    if let Some(bytes) = read_optional(recovery, REBOOT, 32)? {
        let prior = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("QNX update reboot attempt marker invalid")?;
        if now.checked_sub(prior).is_some_and(|elapsed| elapsed < 30) {
            return Ok(());
        }
    }
    recovery
        .write_atomic(REBOOT, now.to_string().as_bytes(), MODE)
        .map_err(|e| e.to_string())?;
    transport.dispatch_reboot()
}
