//! Device-generated authority and the QNX boot configuration it can bind.
use crate::wire::Transport;
use crate::{ascii_json, catalog::BuildIdentity, digest, qnx_install::QnxInstallStage, Result};
use alloc::{format, string::String, vec::Vec};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

fn raw32(text: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(text).map_err(|_| "invalid device public key")?;
    bytes
        .try_into()
        .map_err(|_| "device public key must be raw32".into())
}

/// Provisioned only by the root installer/operator. No app request accepts these fields.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Provision {
    pub schema_version: u32,
    pub pair_id: String,
    pub authority_epoch: String,
    pub android_public_key: String,
    pub qnx_public_key: String,
    pub transport: Transport,
}
impl Provision {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || ![
                &self.pair_id,
                &self.authority_epoch,
                &self.android_public_key,
                &self.qnx_public_key,
            ]
            .iter()
            .all(|s| digest(s))
            || self.android_public_key == self.qnx_public_key
        {
            return Err("invalid explicit Cluster pairing".into());
        }
        VerifyingKey::from_bytes(&raw32(&self.android_public_key)?)
            .map_err(|_| "invalid Android desired authority key")?;
        VerifyingKey::from_bytes(&raw32(&self.qnx_public_key)?)
            .map_err(|_| "invalid QNX receipt authority key")?;
        self.transport.validate()
    }
    /// Enforce separation from all four product signing roles supplied by the caller.
    pub fn validate_roles(&self, roles: &[&[u8; 32]; 4]) -> Result<()> {
        self.validate()?;
        let android = raw32(&self.android_public_key)?;
        let qnx = raw32(&self.qnx_public_key)?;
        if roles.iter().any(|role| **role == android || **role == qnx) {
            return Err("device and release authorities must be distinct".into());
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairingProfile {
    pub root: String,
    pub expected_executable: String,
    pub expected_build_ids: Vec<BuildIdentity>,
    pub profile: Applicability,
    pub host: String,
    pub port: u16,
    pub listen_address: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Applicability {
    pub chip: Option<String>,
    pub vehicle: Option<String>,
    pub powertrain: Option<String>,
    pub market: Option<String>,
    pub qnx_version: Option<String>,
}

impl PairingProfile {
    /// The product transport for the admitted Free A9 profile. The QNX probe
    /// supplies the actual process identity before a boot configuration exists.
    pub fn free_a9(powertrain: Option<String>) -> Self {
        Self {
            root: "/var/voboost".into(),
            expected_executable: "/usr/bin/gauge".into(),
            expected_build_ids: Vec::new(),
            profile: Applicability {
                chip: Some("8155".into()),
                vehicle: Some("free".into()),
                powertrain,
                market: Some("china".into()),
                qnx_version: None,
            },
            host: "172.16.100.22".into(),
            port: 4433,
            listen_address: "172.16.100.22".into(),
        }
    }

    pub fn with_observation(&self, observation: &QnxInstallStage) -> Result<Self> {
        if self.root != observation.root
            || self.expected_executable != observation.expected_executable
        {
            return Err("pairing paths differ from native structural observations".into());
        }
        let mut profile = self.clone();
        profile.expected_build_ids = observation.expected_build_ids.clone();
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        if !crate::safe_path(&self.root)
            || self.root.len() + 17 > 103
            || !crate::safe_path(&self.expected_executable)
            || self.port == 0
            || self.host.parse::<core::net::Ipv4Addr>().is_err()
            || self.listen_address.parse::<core::net::Ipv4Addr>().is_err()
            || self.expected_build_ids.is_empty()
            || self.expected_build_ids.len() > 8
        {
            return Err("invalid explicit native pairing profile".into());
        }
        let mut prior = "";
        let mut executable = false;
        for build in &self.expected_build_ids {
            if !crate::safe_path(&build.path)
                || build.path.as_str() <= prior
                || build.build_id.is_empty()
                || build.build_id.len() > 128
                || build.build_id.len() % 2 != 0
                || !build
                    .build_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid ordered native build identity".into());
            }
            prior = &build.path;
            executable |= build.path == self.expected_executable;
        }
        if !executable {
            return Err("native executable build identity missing".into());
        }
        for axis in [
            &self.profile.chip,
            &self.profile.vehicle,
            &self.profile.powertrain,
            &self.profile.market,
            &self.profile.qnx_version,
        ]
        .into_iter()
        .flatten()
        {
            if axis.is_empty()
                || axis.len() > 64
                || !axis
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return Err("invalid native applicability axis".into());
            }
        }
        Ok(())
    }
}

/// Contains the IPC secret. Keep the canonical form in private operation storage.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PairingMaterial {
    pub pair_id: String,
    pub authority_epoch: String,
    pub android_public_key: String,
    pub qnx_public_key: String,
    pub ipc_secret: String,
    pub client_certificate_sha256: String,
}

impl PairingMaterial {
    fn validate(&self) -> Result<()> {
        if ![
            &self.pair_id,
            &self.authority_epoch,
            &self.android_public_key,
            &self.qnx_public_key,
            &self.ipc_secret,
            &self.client_certificate_sha256,
        ]
        .iter()
        .all(|value| digest(value))
            || self.android_public_key == self.qnx_public_key
            || self.ipc_secret == self.android_public_key
            || self.ipc_secret == self.qnx_public_key
        {
            return Err("invalid device pairing authority".into());
        }
        Ok(())
    }

    pub fn boot_config(&self, profile: &PairingProfile) -> Result<Vec<u8>> {
        profile.validate()?;
        self.validate()?;
        ascii_json(&BootConfig {
            schema_version: 1,
            root: &profile.root,
            pair_id: &self.pair_id,
            authority_epoch: &self.authority_epoch,
            android_public_key: &self.android_public_key,
            qnx_public_key: &self.qnx_public_key,
            ipc_secret: &self.ipc_secret,
            boot_identity_file: format!("/dev/shmem/voboost-boot-{}", self.pair_id),
            expected_executable: &profile.expected_executable,
            expected_build_ids: &profile.expected_build_ids,
            profile: &profile.profile,
            listen: Listen {
                address: &profile.listen_address,
                port: profile.port,
            },
            tls: Tls {
                server_certificate: format!("{}/server.crt", profile.root),
                server_private_key: format!("{}/server.key", profile.root),
                client_ca: format!("{}/client-ca.crt", profile.root),
                client_certificate_sha256: &self.client_certificate_sha256,
            },
        })
    }
}

pub const INSTALL_SETUP_FILE: &str = "cluster-install-setup.json";
pub const MAX_INSTALL_SETUP: usize = 64 * 1024;
pub const INSTALL_RECOVERY_DIRECTORY: &str = "cluster-install";
pub const INSTALL_COMPLETION_FILE: &str = "complete.json";
pub const MAX_INSTALL_COMPLETION: usize = 1024;

/// Android's protected completion record. No pairing keys or credentials.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallCompletion {
    pub schema_version: u32,
    pub android_transaction_id: String,
    pub cluster_transaction_id: String,
    pub release_manifest_sha256: String,
    pub pair_id: String,
    pub boot_id: String,
}

impl InstallCompletion {
    pub fn parse(bytes: &[u8], transaction: &str, manifest: &str) -> Result<Self> {
        let completion = Self::parse_for_transaction(bytes, transaction)?;
        if completion.release_manifest_sha256 != manifest {
            return Err("Cluster install completion differs from the accepted product".into());
        }
        Ok(completion)
    }

    /// Parses a retained terminal record whose installation transaction is known.
    pub fn parse_for_transaction(bytes: &[u8], transaction: &str) -> Result<Self> {
        let completion: Self = crate::parse_canonical(bytes, MAX_INSTALL_COMPLETION)
            .map_err(|_| "Cluster install completion is invalid")?;
        if completion.schema_version != 1
            || completion.android_transaction_id != transaction
            || [
                transaction,
                &completion.release_manifest_sha256,
                &completion.cluster_transaction_id,
                &completion.pair_id,
                &completion.boot_id,
            ]
            .iter()
            .any(|value| !digest(value))
        {
            return Err("Cluster install completion differs from the accepted product".into());
        }
        Ok(completion)
    }
}

/// Private payload sealed with a root-owned initial-install staging directory.
/// Its transaction and challenge precede any QNX preparation or mutation.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallSetup {
    pub schema_version: u32,
    pub transaction_id: String,
    pub release_manifest_sha256: String,
    pub cluster_transaction_id: String,
    pub challenge: String,
    pub pairing: PairingMaterial,
    pub provision: Provision,
    pub android_seed: [u8; 32],
    pub transport_credentials: Vec<u8>,
    pub cluster_seed: [u8; 32],
    pub server_certificate: Vec<u8>,
    pub server_private_key: Vec<u8>,
    pub client_ca: Vec<u8>,
}

impl Drop for InstallSetup {
    fn drop(&mut self) {
        self.android_seed.fill(0);
        self.cluster_seed.fill(0);
        self.transport_credentials.fill(0);
        self.server_private_key.fill(0);
        let mut ipc = core::mem::take(&mut self.pairing.ipc_secret).into_bytes();
        ipc.fill(0);
    }
}

impl InstallSetup {
    pub fn parse(bytes: &[u8], transaction: &str, manifest: &str) -> Result<Self> {
        let setup: Self = crate::parse_canonical(bytes, MAX_INSTALL_SETUP)
            .map_err(|_| "private Cluster install setup is invalid")?;
        setup.validate(transaction, manifest)?;
        Ok(setup)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate(&self.transaction_id, &self.release_manifest_sha256)?;
        let mut bytes = ascii_json(self)?;
        if bytes.len() > MAX_INSTALL_SETUP {
            bytes.fill(0);
            return Err("private Cluster install setup exceeds its byte bound".into());
        }
        Ok(bytes)
    }

    fn validate(&self, transaction: &str, manifest: &str) -> Result<()> {
        self.pairing.validate()?;
        self.provision.validate()?;
        let pairing = &self.pairing;
        let provision = &self.provision;
        if self.schema_version != 1
            || self.transaction_id != transaction
            || self.release_manifest_sha256 != manifest
            || ![
                transaction,
                manifest,
                &self.cluster_transaction_id,
                &self.challenge,
            ]
            .iter()
            .all(|value| digest(value))
            || self.cluster_transaction_id == self.challenge
            || pairing.pair_id != provision.pair_id
            || pairing.authority_epoch != provision.authority_epoch
            || pairing.android_public_key != provision.android_public_key
            || pairing.qnx_public_key != provision.qnx_public_key
            || pairing.client_certificate_sha256 != provision.transport.client_certificate_sha256
            || hex::encode(
                SigningKey::from_bytes(&self.android_seed)
                    .verifying_key()
                    .as_bytes(),
            ) != provision.android_public_key
            || hex::encode(
                SigningKey::from_bytes(&self.cluster_seed)
                    .verifying_key()
                    .as_bytes(),
            ) != provision.qnx_public_key
            || [
                &self.transport_credentials,
                &self.server_certificate,
                &self.server_private_key,
                &self.client_ca,
            ]
            .iter()
            .any(|bytes| bytes.is_empty() || bytes.len() > 8192)
            || self.transport_credentials.len() as u64 != provision.transport.credentials.size
        {
            return Err("Cluster install setup identity differs".into());
        }
        Ok(())
    }
}

// Field order is the canonical order consumed by the QNX daemon.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BootConfig<'a> {
    schema_version: u32,
    root: &'a str,
    pair_id: &'a str,
    authority_epoch: &'a str,
    android_public_key: &'a str,
    qnx_public_key: &'a str,
    ipc_secret: &'a str,
    boot_identity_file: String,
    expected_executable: &'a str,
    expected_build_ids: &'a [BuildIdentity],
    profile: &'a Applicability,
    listen: Listen<'a>,
    tls: Tls<'a>,
}

#[derive(Serialize)]
struct Listen<'a> {
    address: &'a str,
    port: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Tls<'a> {
    server_certificate: String,
    server_private_key: String,
    client_ca: String,
    client_certificate_sha256: &'a str,
}
