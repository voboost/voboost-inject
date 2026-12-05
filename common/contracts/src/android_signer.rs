//! Expected APK certificate carried inside the role-signed uninstall executable.
//! Decode only the payload covered by the verified native role signature.

use alloc::{string::ToString, vec::Vec};

const MAGIC: &[u8; 8] = b"VBSIGN1\0";
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

fn valid_certificate(certificate: &[u8]) -> bool {
    certificate.first() == Some(&0x30) && (4..=MAX_CERTIFICATE_BYTES).contains(&certificate.len())
}

pub fn append(payload: &mut Vec<u8>, certificate: &[u8]) -> crate::Result<()> {
    if !valid_certificate(certificate) || payload.ends_with(MAGIC) {
        return Err("invalid Android signer certificate or duplicate authority".to_string());
    }
    payload.extend_from_slice(certificate);
    payload.extend_from_slice(&(certificate.len() as u32).to_le_bytes());
    payload.extend_from_slice(MAGIC);
    Ok(())
}

pub fn certificate(payload: &[u8]) -> crate::Result<&[u8]> {
    let invalid = || "invalid Android signer authority in uninstall executable".to_string();
    let body = payload.strip_suffix(MAGIC).ok_or_else(invalid)?;
    let offset = body.len().checked_sub(4).ok_or_else(invalid)?;
    let length = u32::from_le_bytes(body[offset..].try_into().map_err(|_| invalid())?) as usize;
    let start = offset.checked_sub(length).ok_or_else(invalid)?;
    let bytes = &body[start..offset];
    if start < 4 || !payload.starts_with(b"\x7fELF") || !valid_certificate(bytes) {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_belongs_to_the_terminal_authority() {
        let der = b"\x30\x03\x02\x01\x01";
        let mut payload = b"\x7fELF fixture".to_vec();
        assert!(certificate(&payload).is_err());
        append(&mut payload, der).unwrap();
        assert_eq!(certificate(&payload).unwrap(), der);
        assert!(append(&mut payload, der).is_err());
        assert!(certificate(&payload[..payload.len() - 1]).is_err());
        let length = payload.len() - MAGIC.len() - 4;
        payload[length..length + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(certificate(&payload).is_err());
    }
}
