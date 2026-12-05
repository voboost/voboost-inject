//! Operator hold on new injection and rebind admissions, bound to one boot.
//!
//! The resident owner writes the record; the injection host only reads it.
//! A record of another boot never applies, so a reboot ends the hold.
use serde::{Deserialize, Serialize};
use voboost_contract::operation::canonical_boot_id;

pub const FILE: &str = "injection-admission.json";
pub const MAX_BYTES: usize = 256;
const MAX_USER_REVISION: u64 = i64::MAX as u64;

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Admission {
    pub schema_version: u8,
    pub paused: bool,
    pub boot_id: String,
    /// Revision of the saved user configuration when the operator decided.
    pub user_revision: u64,
}

impl Admission {
    pub fn new(paused: bool, boot_id: &str, user_revision: u64) -> Result<Self> {
        let value = Self {
            schema_version: 1,
            paused,
            boot_id: boot_id.into(),
            user_revision,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            return Err("injection admission schema is unsupported".into());
        }
        if !canonical_boot_id(&self.boot_id) {
            return Err("injection admission boot identity is invalid".into());
        }
        if self.user_revision > MAX_USER_REVISION {
            return Err("injection admission user revision is invalid".into());
        }
        Ok(())
    }

    /// The only accepted encoding: canonical compact JSON without a final newline.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|error| error.to_string())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err("injection admission record exceeds bound".into());
        }
        let value: Self = serde_json::from_slice(bytes)
            .map_err(|_| "injection admission record is invalid".to_string())?;
        if value.encode()? != bytes {
            return Err("injection admission record is not canonical".into());
        }
        Ok(value)
    }
}

/// Whether the retained record pauses admissions in `boot_id`.
/// An absent record admits; a record of another boot is ignored.
pub fn paused(record: Option<&[u8]>, boot_id: &str) -> Result<bool> {
    let Some(bytes) = record else {
        return Ok(false);
    };
    if !canonical_boot_id(boot_id) {
        return Err("injection admission boot identity is invalid".into());
    }
    let admission = Admission::decode(bytes)?;
    Ok(admission.boot_id == boot_id && admission.paused)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "11111111-1111-4111-8111-111111111111";
    const B: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn record_is_canonical_and_bound_to_its_boot() {
        let paused_record = Admission::new(true, A, 7).unwrap();
        assert_eq!(
            paused_record.encode().unwrap(),
            br#"{"schemaVersion":1,"paused":true,"bootId":"11111111-1111-4111-8111-111111111111","userRevision":7}"#
        );
        assert_eq!(
            Admission::decode(&paused_record.encode().unwrap()).unwrap(),
            paused_record
        );
        assert!(paused(Some(&paused_record.encode().unwrap()), A).unwrap());
        // The same record never survives the boot it was written for.
        assert!(!paused(Some(&paused_record.encode().unwrap()), B).unwrap());
        assert!(!paused(None, A).unwrap());
        let resumed = Admission::new(false, A, 8).unwrap();
        assert!(!paused(Some(&resumed.encode().unwrap()), A).unwrap());
    }

    #[test]
    fn foreign_shape_unknown_field_and_noncanonical_bytes_fail_closed() {
        let valid = Admission::new(true, A, 0).unwrap().encode().unwrap();
        for bytes in [
            b"".as_slice(),
            b"{}",
            br#"{"schemaVersion":1,"paused":true,"bootId":"11111111-1111-4111-8111-111111111111"}"#,
            br#"{"schemaVersion":1,"paused":"true","bootId":"11111111-1111-4111-8111-111111111111","userRevision":0}"#,
            br#"{"schemaVersion":1,"paused":true,"bootId":"11111111-1111-4111-8111-111111111111","userRevision":0,"ttl":90}"#,
            br#"{"schemaVersion":1,"bootId":"11111111-1111-4111-8111-111111111111","paused":true,"userRevision":0}"#,
            b"{\"schemaVersion\":1,\"paused\":true,\"bootId\":\"11111111-1111-4111-8111-111111111111\",\"userRevision\":0}\n",
        ] {
            assert!(Admission::decode(bytes).is_err(), "{bytes:?}");
            assert!(paused(Some(bytes), A).is_err(), "{bytes:?}");
        }
        let mut padded = valid.clone();
        padded.push(b' ');
        assert!(Admission::decode(&padded).is_err());
        assert!(Admission::decode(&vec![b' '; MAX_BYTES + 1]).is_err());
        for (boot, revision) in [("", 0), (A, u64::MAX)] {
            assert!(Admission::new(true, boot, revision).is_err());
        }
        assert!(paused(Some(&valid), "not-a-boot").is_err());
    }
}
