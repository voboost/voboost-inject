//! Continue the accepted initial install on the head unit, without desktop I/O.

use crate::{cluster_control::Store, cluster_transport::Transport, config, log, trust};
use std::{
    io::ErrorKind,
    path::Path,
    time::{Duration, Instant},
};
use voboost_contract::{
    domain_core::{
        ascii_json,
        cluster::DeliveryState,
        domain_operation::QnxInstallAuthority,
        hash, parse_canonical,
        qnx_install::QnxInstallStage,
        qnx_pairing::{
            InstallCompletion, InstallSetup, PairingProfile, INSTALL_COMPLETION_FILE,
            INSTALL_RECOVERY_DIRECTORY, INSTALL_SETUP_FILE, MAX_INSTALL_COMPLETION,
            MAX_INSTALL_SETUP,
        },
    },
    operation::{self, CurrentOperationObservation, Operation, OperationDescriptor},
    release::{self, ArtifactRole, Manifest, MANIFEST_NAME, MANIFEST_SIGNATURE_NAME},
    runtime_owner::ClusterPairing,
};
use voboost_qconn::bootstrap::{self, Transport as _};
use voboost_shared::{
    secure_fs::Directory,
    vehicle_profile::{AndroidVersion, Chip, Fact, Known, Market, Vehicle},
};

const COMPONENT: &str = "cluster.install";
const HELPER: &str = "voboost-cluster-daemon";
const PENDING: &str = "pending-receipt.json";
const RETIRED: &str = "retired.json";
const ACTIVATION_BOOT: &str = "activation-boot.json";
const COURIER_WAKE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct CourierWake {
    last_attempt: Option<(String, Instant)>,
}

impl CourierWake {
    fn request(
        &mut self,
        boot: &str,
        now: Instant,
        wake: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if self.last_attempt.as_ref().is_some_and(|(previous, at)| {
            previous == boot && now.saturating_duration_since(*at) < COURIER_WAKE_INTERVAL
        }) {
            return Ok(());
        }
        self.last_attempt = Some((boot.to_owned(), now));
        wake()
    }
}

pub(super) fn start() -> Result<(), String> {
    let root = Path::new(config::ROOT_ZONE);
    if !root
        .join("recovery")
        .join(INSTALL_RECOVERY_DIRECTORY)
        .try_exists()
        .map_err(fs_error)?
    {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("cluster-install".into())
        .spawn(move || {
            let mut previous = None;
            let mut courier = CourierWake::default();
            loop {
                if stopped() {
                    return;
                }
                match continue_install(root, &mut courier) {
                    Ok(false) => (),
                    Ok(true) => return,
                    Err(error)
                        if matches!(
                            error.as_str(),
                            "operation busy"
                                | "directory transaction lock deadline"
                                | crate::cluster_transport::CANCELLED
                        ) => {}
                    Err(error) => {
                        if previous.as_ref() != Some(&error) {
                            log::err(COMPONENT, &error);
                            previous = Some(error);
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        })
        .map(|_| ())
        .map_err(|error| format!("start Cluster installation: {error}"))
}

fn stopped() -> bool {
    crate::uninstall::request_present() || crate::uninstall::prepared_marker_valid()
}

fn current(root: &Path) -> Result<Option<OperationDescriptor>, String> {
    match operation::observe_current_in(root)? {
        CurrentOperationObservation::Busy => Ok(None),
        CurrentOperationObservation::Snapshot(observed) => Ok(observed.descriptor().cloned()),
    }
}

pub(super) fn require_idle_for_update(root: &Path) -> Result<(), String> {
    let root = Directory::open(root).map_err(fs_error)?;
    let Some(recovery) = optional(root.open_child("recovery"))? else {
        return Ok(());
    };
    let Some(setups) = optional(recovery.open_child(INSTALL_RECOVERY_DIRECTORY))? else {
        return Ok(());
    };
    for transaction in setups.entry_names_bounded(257).map_err(fs_error)? {
        if !voboost_contract::domain_core::digest(&transaction) {
            return Err("Cluster install recovery contains an unknown transaction".into());
        }
        let directory = setups.open_child(&transaction).map_err(fs_error)?;
        if directory.entry_exists(INSTALL_SETUP_FILE).map_err(fs_error)? {
            return Err("Cluster installation must complete before product update".into());
        }
    }
    Ok(())
}

fn continue_install(root: &Path, courier: &mut CourierWake) -> Result<bool, String> {
    let Some(operation) = current(root)? else {
        return Ok(false);
    };
    if operation.operation != Operation::Install || operation.outcome == "failed" {
        return Ok(true);
    }
    let Some(job) = Install::read(root, &operation.transaction_id)? else {
        return Ok(operation.outcome == "complete");
    };
    if operation.outcome != "complete" {
        job.prepare_only(root)?;
        return Ok(false);
    }
    job.complete(root, courier)
}

struct Install {
    directory: Directory,
    manifest: Manifest,
    setup: InstallSetup,
}

impl Install {
    fn read(root: &Path, transaction: &str) -> Result<Option<Self>, String> {
        let recovery = Directory::open(root)
            .map_err(fs_error)?
            .open_child("recovery")
            .map_err(fs_error)?
            .open_child(INSTALL_RECOVERY_DIRECTORY)
            .map_err(fs_error)?;
        let Some(directory) = optional(recovery.open_child(transaction))? else {
            return Ok(None);
        };
        directory
            .validate_owner_mode(0, 0, 0o700)
            .map_err(fs_error)?;
        let Some(mut bytes) =
            optional(directory.read_trusted(INSTALL_SETUP_FILE, MAX_INSTALL_SETUP, 0o600))?
        else {
            return Ok(None);
        };
        let result = (|| {
            let signed = directory
                .read_trusted(MANIFEST_NAME, release::MAX_MANIFEST_BYTES, 0o600)
                .map_err(fs_error)?;
            let signature = directory
                .read_trusted(MANIFEST_SIGNATURE_NAME, 64, 0o600)
                .map_err(fs_error)?;
            let manifest = release::verify_manifest_signature(
                &signed,
                &signature,
                &trust::release_catalog_public_key(),
            )?;
            let active = crate::installed_product::load_manifest_in(root)?;
            if manifest != active || manifest.artifact(HELPER)?.role != ArtifactRole::QnxDaemon {
                return Err("retained Cluster product differs from the installed manifest".into());
            }
            InstallSetup::parse(&bytes, transaction, &manifest.digest()?)
                .map(|setup| (manifest, setup))
        })();
        bytes.fill(0);
        let (manifest, setup) = result?;
        Ok(Some(Self {
            directory,
            manifest,
            setup,
        }))
    }

    fn transport(&self, root: &Path) -> Transport {
        let root = root.to_owned();
        let transaction = self.setup.transaction_id.clone();
        let mut transport = Transport::new(Duration::from_secs(240));
        transport.cancel_when(move || {
            stopped()
                || !matches!(current(&root), Ok(Some(operation)) if
            operation.operation == Operation::Install && operation.transaction_id == transaction
                && operation.outcome != "failed")
        });
        transport
    }

    fn prepare_only(&self, root: &Path) -> Result<(), String> {
        let _profile = profile(root)?;
        let mut transport = self.transport(root);
        transport.remaining()?;
        self.commit_pairing()?;
        self.prepare(&mut transport).map(|_| ())
    }

    fn commit_pairing(&self) -> Result<(), String> {
        Store::production().commit_provision(ClusterPairing {
            provision: ascii_json(&self.setup.provision)?,
            seed: self.setup.android_seed.to_vec(),
            credentials: self.setup.transport_credentials.clone(),
        })
    }

    fn prepare(&self, transport: &mut Transport) -> Result<QnxInstallStage, String> {
        let transaction = &self.setup.cluster_transaction_id;
        let report = format!("/var/voboost-stage-{transaction}/prepare.json");
        if !transport.probe_absent(&report)? {
            return bootstrap::verify_preparation(
                &[],
                &transport.read(&report, 16384)?,
                transaction,
                false,
            );
        }
        bootstrap::prepare(
            transport,
            transaction,
            &self.payload(HELPER)?,
            false,
            |bytes, transaction| {
                if bytes.is_empty() {
                    return Ok(());
                }
                QnxInstallStage::parse(bytes, transaction)
                    .map(|_| ())
                    .map_err(|_| "Cluster preparation rejected by its native helper".into())
            },
        )
        .map(|(_, stage)| stage)
    }

    fn complete(&self, root: &Path, courier: &mut CourierWake) -> Result<bool, String> {
        if let Some(bytes) = optional(self.directory.read_trusted(
            INSTALL_COMPLETION_FILE,
            MAX_INSTALL_COMPLETION,
            0o600,
        ))? {
            let completion = InstallCompletion::parse(
                &bytes,
                &self.setup.transaction_id,
                &self.setup.release_manifest_sha256,
            )?;
            if completion.cluster_transaction_id != self.setup.cluster_transaction_id
                || completion.pair_id != self.setup.provision.pair_id
            {
                return Err("Cluster completion differs from the accepted pairing".into());
            }
            self.erase_setup()?;
            return Ok(true);
        }
        let profile = profile(root)?;
        let mut transport = self.transport(root);
        let setup = &self.setup;
        let key = hex::decode(&setup.provision.qnx_public_key)
            .map_err(|_| "invalid QNX receipt key")?
            .try_into()
            .map_err(|_| "invalid QNX receipt key length")?;
        let catalog = self.manifest.artifact("agents.json")?;
        let authority = QnxInstallAuthority {
            qnx_public_key: &key,
            pair_id: &setup.provision.pair_id,
            authority_epoch: &setup.provision.authority_epoch,
            challenge: &setup.challenge,
            transaction_id: &setup.cluster_transaction_id,
            release_manifest_sha256: &setup.release_manifest_sha256,
            catalog_sha256: &catalog.sha256,
        };
        transport.remaining()?;
        self.commit_pairing()?;
        if let Some(receipt) = optional(self.directory.read_trusted(PENDING, 16384, 0o600))? {
            bootstrap::verify_install_receipt(receipt, &authority)?;
        } else {
            let stage = self.prepare(&mut transport)?;
            let applied = match bootstrap::observe_install_receipt(
                &mut transport,
                &stage.receipt_file,
                &authority,
            )? {
                Some(applied) => applied,
                None => self.apply(&mut transport, &stage, &authority, &profile)?,
            };
            self.directory
                .write_atomic(PENDING, &applied.signed_receipt, 0o600)
                .map_err(fs_error)?;
        }
        let transaction = &setup.cluster_transaction_id;
        let helper = format!("/var/voboost-bootstrap-{transaction}");
        let retired = ascii_json(transaction)?;
        match optional(self.directory.read_trusted(RETIRED, 128, 0o600))? {
            Some(bytes) if bytes == retired => (),
            Some(_) => return Err("Cluster installation retirement transaction differs".into()),
            None => {
                bootstrap::finish_install(&mut transport, &helper, transaction)?;
                self.directory
                    .write_atomic(RETIRED, &retired, 0o600)
                    .map_err(fs_error)?;
            }
        }
        if !transport.probe_absent(&helper)? {
            bootstrap::retire_bootstrap_helper(&mut transport, &helper, &self.payload(HELPER)?)?;
        }
        let boot =
            bootstrap::activate_after_install_with(&mut transport, authority.pair_id, |current| {
                match optional(self.directory.read_trusted(ACTIVATION_BOOT, 128, 0o600))? {
                    Some(bytes) => parse_canonical(&bytes, 128),
                    None => {
                        self.directory
                            .write_atomic(ACTIVATION_BOOT, &ascii_json(current)?, 0o600)
                            .map_err(fs_error)?;
                        Ok(current.to_owned())
                    }
                }
            })?;
        let snapshot = Store::production().snapshot()?;
        if !snapshot.is_some_and(|snapshot| {
            matches!(snapshot.delivery_state, DeliveryState::Idle)
                && snapshot.catalog_sha256 == authority.catalog_sha256
                && snapshot.boot_id.as_deref() == Some(boot.as_str())
                && snapshot.daemon_epoch.is_some()
                && snapshot.observation_revision > 0
        }) {
            // The startup delivery job can finish before the new QNX service is ready.
            courier.request(&boot, Instant::now(), crate::cluster_control::wake_courier)?;
            return Ok(false);
        }
        let completion = ascii_json(&InstallCompletion {
            schema_version: 1,
            android_transaction_id: setup.transaction_id.clone(),
            cluster_transaction_id: transaction.clone(),
            release_manifest_sha256: setup.release_manifest_sha256.clone(),
            pair_id: authority.pair_id.into(),
            boot_id: boot,
        })?;
        self.directory
            .write_atomic(INSTALL_COMPLETION_FILE, &completion, 0o600)
            .map_err(fs_error)?;
        self.erase_setup()?;
        log::info(COMPONENT, "Cluster daemon confirmed the installed product");
        Ok(true)
    }

    fn apply(
        &self,
        transport: &mut Transport,
        stage: &QnxInstallStage,
        authority: &QnxInstallAuthority<'_>,
        profile: &PairingProfile,
    ) -> Result<bootstrap::AppliedInstall, String> {
        for name in [MANIFEST_NAME, MANIFEST_SIGNATURE_NAME] {
            let bytes = self
                .directory
                .read_trusted(name, release::MAX_MANIFEST_BYTES, 0o600)
                .map_err(fs_error)?;
            transport.upload(&format!("{}/{name}", stage.source_directory), &bytes, 0o600)?;
        }
        for item in self
            .manifest
            .artifacts
            .iter()
            .filter(|item| item.role.in_qnx_install())
        {
            transport.upload(
                &format!("{}/{}", stage.source_directory, item.file),
                &self.payload(&item.file)?,
                0o600,
            )?;
        }
        let setup = &self.setup;
        let observed_profile = profile.with_observation(stage)?;
        let mut boot = setup.pairing.boot_config(&observed_profile)?;
        let result = bootstrap::apply(transport, stage, authority, &boot, false, |name| {
            Ok(match name {
                "qnx-signing.seed" => setup.cluster_seed.to_vec(),
                "server.crt" => setup.server_certificate.clone(),
                "server.key" => setup.server_private_key.clone(),
                "client-ca.crt" => setup.client_ca.clone(),
                _ => return Err("unexpected QNX provisioning member".into()),
            })
        });
        boot.fill(0);
        result
    }

    fn payload(&self, name: &str) -> Result<Vec<u8>, String> {
        let artifact = self.manifest.artifact(name)?;
        if !artifact.role.in_qnx_install() {
            return Err("artifact is outside the signed Cluster closure".into());
        }
        let length = usize::try_from(artifact.size).map_err(|_| "Cluster artifact too large")?;
        let bytes = self
            .directory
            .read_trusted(name, length, 0o600)
            .map_err(fs_error)?;
        if bytes.len() != length || hash(&bytes) != artifact.sha256 {
            return Err(format!(
                "retained Cluster artifact {name} differs from signed release"
            ));
        }
        Ok(bytes)
    }

    fn erase_setup(&self) -> Result<(), String> {
        optional(self.directory.unlink(INSTALL_SETUP_FILE))?;
        self.directory.sync_all().map_err(fs_error)
    }
}

fn profile(root: &Path) -> Result<PairingProfile, String> {
    let profile = crate::profile::ensure_vehicle_profile(root)
        .map_err(|error| error.to_string())?
        .facts;
    if !matches!(
        profile.chip,
        Fact::Known(Known {
            value: Chip::Qualcomm8155
        })
    ) || !matches!(
        profile.vehicle,
        Fact::Known(Known {
            value: Vehicle::Free
        })
    ) || !matches!(
        profile.android,
        Fact::Known(Known {
            value: AndroidVersion::Nine
        })
    ) || !matches!(
        profile.market,
        Fact::Known(Known {
            value: Market::China
        })
    ) {
        return Err("installed vehicle profile does not admit Cluster setup".into());
    }
    let powertrain = match profile.powertrain {
        Fact::Known(Known { value }) => Some(value.as_str()),
        Fact::Unknown(_) => None,
    };
    Ok(PairingProfile::free_a9(powertrain))
}

fn fs_error(error: std::io::Error) -> String {
    format!("read or persist protected Cluster installation: {error}")
}

fn optional<T>(result: std::io::Result<T>) -> Result<Option<T>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn wakes_once_on_ready_boot_and_limits_repeated_attempts() {
        let start = Instant::now();
        let mut courier = CourierWake::default();
        let calls = Cell::new(0);
        let wake = || {
            calls.set(calls.get() + 1);
            Ok(())
        };
        courier.request("first", start, wake).unwrap();
        courier
            .request("first", start + Duration::from_secs(3), wake)
            .unwrap();
        assert_eq!(calls.get(), 1);

        courier
            .request("first", start + Duration::from_secs(30), wake)
            .unwrap();
        courier
            .request("second", start + Duration::from_secs(31), wake)
            .unwrap();
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn retries_transient_broadcast_failure_with_the_same_limit() {
        let start = Instant::now();
        let mut courier = CourierWake::default();
        let error = courier
            .request("first", start, || Err("broadcast unavailable".into()))
            .unwrap_err();
        assert_eq!(error, "broadcast unavailable");
        courier
            .request("first", start + Duration::from_secs(3), || {
                panic!("a failed broadcast must still be rate limited")
            })
            .unwrap();
        let ran = Cell::new(false);
        courier
            .request("first", start + Duration::from_secs(30), || {
                ran.set(true);
                Ok(())
            })
            .unwrap();
        assert!(ran.get());
    }
}
