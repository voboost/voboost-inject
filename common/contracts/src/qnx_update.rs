//! Paired authorization and observations for an exact QNX release transition.

use crate::{
    ascii_json,
    cluster::{envelope_json, sign_envelope, verify_signature},
    digest, parse_canonical, Result, MAX_DOCUMENT_BYTES,
};
use alloc::{string::String, vec::Vec};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

const REQUEST: &[u8] = b"VOBOOST_QNX_UPDATE_REQUEST_V1\0";
const RECEIPT: &[u8] = b"VOBOOST_QNX_UPDATE_RECEIPT_V1\0";
const JSON_LIMIT: usize = MAX_DOCUMENT_BYTES - 68;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub manifest: String,
    pub catalog: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRequest {
    pub schema_version: u32,
    pub pair_id: String,
    pub authority_epoch: String,
    pub transaction_id: String,
    pub challenge: String,
    pub previous: Release,
    pub candidate: Release,
}

impl UpdateRequest {
    fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || (self.previous.manifest == self.candidate.manifest
                && self.previous.catalog != self.candidate.catalog)
            || ![
                &self.pair_id,
                &self.authority_epoch,
                &self.transaction_id,
                &self.challenge,
                &self.previous.manifest,
                &self.previous.catalog,
                &self.candidate.manifest,
                &self.candidate.catalog,
            ]
            .iter()
            .all(|value| digest(value))
        {
            return Err("invalid QNX update authority".into());
        }
        Ok(())
    }

    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>> {
        self.validate()?;
        sign_envelope(&ascii_json(self)?, REQUEST, key)
    }

    pub fn verify(envelope: &[u8], key: &VerifyingKey) -> Result<Self> {
        let json = envelope_json(envelope)?;
        verify_signature(json, &envelope[4 + json.len()..], REQUEST, key)?;
        let request: Self = parse_canonical(json, JSON_LIMIT)?;
        request.validate()?;
        Ok(request)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateReceipt {
    pub schema_version: u32,
    pub request: UpdateRequest,
    pub previous_boot: String,
    pub boot: String,
    pub daemon_epoch: Option<String>,
}

impl UpdateReceipt {
    fn validate(&self) -> Result<()> {
        self.request.validate()?;
        if self.schema_version != 1
            || !digest(&self.previous_boot)
            || !digest(&self.boot)
            || match &self.daemon_epoch {
                Some(epoch) => self.boot == self.previous_boot || !digest(epoch),
                None => self.boot != self.previous_boot,
            }
        {
            return Err("invalid QNX update boot evidence".into());
        }
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.daemon_epoch.is_some()
    }

    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>> {
        self.validate()?;
        sign_envelope(&ascii_json(self)?, RECEIPT, key)
    }

    pub fn verify(envelope: &[u8], key: &VerifyingKey, request: &UpdateRequest) -> Result<Self> {
        let json = envelope_json(envelope)?;
        verify_signature(json, &envelope[4 + json.len()..], RECEIPT, key)?;
        let receipt: Self = parse_canonical(json, JSON_LIMIT)?;
        receipt.validate()?;
        if &receipt.request != request {
            return Err("QNX update receipt does not match its request".into());
        }
        Ok(receipt)
    }
}

#[cfg(test)]
#[path = "qnx_update.test.rs"]
mod tests;
