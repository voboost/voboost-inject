//! Protected observations emitted by the QNX installation helper.
use crate::{
    catalog::BuildIdentity, digest, domain_operation::RootScope, parse_canonical, printable,
    safe_path, Result,
};
use alloc::{format, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

/// Binds the exact paths and runtime identity observed during preparation.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QnxInstallStage {
    pub schema_version: u32,
    pub transaction_id: String,
    pub root: String,
    pub stage_directory: String,
    pub source_directory: String,
    pub provision_directory: String,
    pub bootfile: String,
    pub integration_file: String,
    pub receipt_file: String,
    pub prepare_report_file: String,
    pub effective_uid: u32,
    pub root_uid: u32,
    pub root_mode: u32,
    pub existing_bootfile: bool,
    pub existing_installation: bool,
    pub startup_file: String,
    pub startup_bytes: u64,
    pub original_sha256: String,
    pub anchor: String,
    pub startup_profile: String,
    pub root_device_id: String,
    pub expected_executable: String,
    pub expected_executable_sha256: String,
    pub expected_executable_bytes: u64,
    pub expected_build_ids: Vec<BuildIdentity>,
}
impl QnxInstallStage {
    /// Uses the persistent paths and identity reported by preparation.
    pub fn integration(&self, challenge: String) -> QnxIntegration {
        QnxIntegration {
            schema_version: 1,
            bootfile: self.bootfile.clone(),
            source_directory: self.source_directory.clone(),
            provision_directory: Some(self.provision_directory.clone()),
            startup_file: self.startup_file.clone(),
            original_sha256: self.original_sha256.clone(),
            anchor: self.anchor.clone(),
            startup_profile: Some(QnxStartupProfile::Clusterboot),
            scope: RootScope::Persistent,
            root_device_id: self.root_device_id.clone(),
            transaction_id: self.transaction_id.clone(),
            challenge,
            receipt_file: self.receipt_file.clone(),
        }
    }

    pub fn parse(bytes: &[u8], transaction: &str) -> Result<Self> {
        Self::parse_mode(bytes, transaction, false)
    }
    pub fn parse_mode(bytes: &[u8], transaction: &str, retained: bool) -> Result<Self> {
        let stage: Self = parse_canonical(bytes, 16_384)
            .map_err(|_| "QNX bootstrap stage observation is invalid")?;
        let directory = format!("/var/voboost-stage-{transaction}");
        if stage.schema_version != 1
            || stage.transaction_id != transaction
            || stage.root != "/var/voboost"
            || stage.stage_directory != directory
            || stage.source_directory != format!("{directory}/source")
            || stage.provision_directory != format!("{directory}/provision")
            || stage.bootfile != "/var/voboost/boot.json"
            || stage.integration_file != format!("{directory}/integration.json")
            || stage.receipt_file != format!("{directory}/receipt.json")
            || stage.prepare_report_file != format!("{directory}/prepare.json")
            || stage.effective_uid != 0
            || stage.root_uid != 0
            || stage.root_mode != 0o700
            || stage.startup_file != "/scripts/startup_cluster.sh"
            || (stage.startup_bytes == 0 || stage.startup_bytes > 1024 * 1024)
            || !digest(&stage.original_sha256)
            || stage.anchor != "clusterboot &"
            || stage.startup_profile != "clusterboot"
            || stage.root_device_id.is_empty()
            || stage.root_device_id.len() > 20
            || stage.root_device_id.parse::<u64>().is_err()
            || stage.expected_executable != "/usr/bin/gauge"
            || !digest(&stage.expected_executable_sha256)
            || (stage.expected_executable_bytes == 0
                || stage.expected_executable_bytes > 64 * 1024 * 1024)
            || stage.expected_build_ids.len() != 1
            || stage.expected_build_ids[0].path != "/usr/bin/gauge"
            || (stage.expected_build_ids[0].build_id.is_empty()
                || stage.expected_build_ids[0].build_id.len() > 128
                || !stage.expected_build_ids[0].build_id.len().is_multiple_of(2)
                || !stage.expected_build_ids[0]
                    .build_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err("QNX protected bootstrap preconditions were not proved".into());
        }
        if (stage.existing_bootfile && !retained) || stage.existing_installation {
            return Err("QNX pairing or installation already exists; preserve its authority and reconcile explicitly".into());
        }
        Ok(stage)
    }
}

/// Structurally probed OEM launcher integrations. This changes only where the
/// environment is inherited; runtime admission still verifies the actual process.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum QnxStartupProfile {
    Clusterboot,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QnxIntegration {
    pub schema_version: u32,
    pub bootfile: String,
    pub source_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision_directory: Option<String>,
    pub startup_file: String,
    pub original_sha256: String,
    pub anchor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_profile: Option<QnxStartupProfile>,
    pub scope: RootScope,
    pub root_device_id: String,
    pub transaction_id: String,
    pub challenge: String,
    pub receipt_file: String,
}

impl QnxIntegration {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse_canonical(bytes, 16384)?;
        if value
            .provision_directory
            .as_deref()
            .is_some_and(|p| !safe_path(p))
            || value.schema_version != 1
            || ![
                &value.bootfile,
                &value.source_directory,
                &value.startup_file,
                &value.receipt_file,
            ]
            .iter()
            .all(|v| safe_path(v))
            || ![
                &value.original_sha256,
                &value.transaction_id,
                &value.challenge,
            ]
            .iter()
            .all(|v| digest(v))
            || !printable(&value.root_device_id, 128)
            || value.anchor.is_empty()
            || value.anchor.len() > 2048
            || !value.anchor.is_ascii()
            || value.anchor.contains('\0')
        {
            return Err("explicit native integration input rejected".into());
        }
        Ok(value)
    }
}
