//! Durable handoff from signed Android install admission to the QNX lifecycle.
use crate::contract::InstallDescriptor;
use std::{collections::BTreeMap, io::ErrorKind, path::Path};
use voboost_contract::{
    domain_core::qnx_pairing::{INSTALL_RECOVERY_DIRECTORY, INSTALL_SETUP_FILE},
    release::{MANIFEST_NAME, MANIFEST_SIGNATURE_NAME},
};
use voboost_shared::secure_fs::Directory;

/// `captured` is the exact inventory already verified under the install lease.
pub fn retain(
    root: &Path,
    transaction: &str,
    descriptor: &InstallDescriptor,
    captured: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let Some(setup) = captured.get(INSTALL_SETUP_FILE) else {
        return Ok(());
    };
    if !crate::contract::lower_hash(transaction) {
        return Err("invalid Cluster install handoff transaction".into());
    }
    let root = Directory::open(root).map_err(|error| error.to_string())?;
    let recovery = root
        .open_child("recovery")
        .map_err(|error| error.to_string())?;
    recovery
        .validate_owner_mode(
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            0o700,
        )
        .map_err(|error| error.to_string())?;
    let handoff = recovery
        .open_or_create_private_child(INSTALL_RECOVERY_DIRECTORY)
        .and_then(|directory| directory.open_or_create_private_child(transaction))
        .map_err(|error| format!("open private Cluster install handoff: {error}"))?;
    if handoff
        .entry_exists(INSTALL_SETUP_FILE)
        .map_err(|error| error.to_string())?
    {
        require_same(&handoff, INSTALL_SETUP_FILE, setup)?;
        return Ok(());
    }
    let members = [MANIFEST_NAME, MANIFEST_SIGNATURE_NAME].into_iter().chain(
        descriptor
            .artifacts
            .iter()
            .filter(|member| member.role.in_qnx_install())
            .map(|member| member.file.as_str()),
    );
    for name in members {
        let bytes = captured
            .get(name)
            .ok_or_else(|| format!("verified Cluster install member {name} missing"))?;
        if handoff
            .entry_exists(name)
            .map_err(|error| error.to_string())?
        {
            require_same(&handoff, name, bytes)?;
        } else {
            handoff
                .write_atomic(name, bytes, 0o600)
                .map_err(|error| format!("retain Cluster install member {name}: {error}"))?;
        }
    }
    // The worker can only start once the last member, containing the bound
    // transaction and device authority, is published durably.
    handoff
        .write_atomic(INSTALL_SETUP_FILE, setup, 0o600)
        .map_err(|error| format!("publish private Cluster install setup: {error}"))
}

fn require_same(directory: &Directory, name: &str, expected: &[u8]) -> Result<(), String> {
    let mut observed = directory
        .read_trusted(name, expected.len(), 0o600)
        .map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                format!("retained Cluster install member {name} disappeared")
            } else {
                format!("read retained Cluster install member {name}: {error}")
            }
        })?;
    let same = observed == expected;
    observed.fill(0);
    if !same {
        return Err(format!("retained Cluster install member {name} differs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn handoff_publishes_setup_last_and_keeps_only_the_qnx_closure() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = tempfile::tempdir_in(workspace).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.path().join("recovery"))
            .unwrap();
        let descriptor = InstallDescriptor::parse(include_bytes!(
            "../../test/fixtures/product-release/voboost/valid/minimal.json"
        ))
        .unwrap();
        let mut captured = descriptor
            .artifacts
            .iter()
            .map(|artifact| (artifact.file.clone(), artifact.file.as_bytes().to_vec()))
            .collect::<BTreeMap<_, _>>();
        captured.insert(MANIFEST_NAME.into(), b"manifest".to_vec());
        captured.insert(MANIFEST_SIGNATURE_NAME.into(), b"signature".to_vec());
        captured.insert(INSTALL_SETUP_FILE.into(), b"verified setup".to_vec());
        let transaction = "3".repeat(64);
        let handoff = root
            .path()
            .join("recovery")
            .join(INSTALL_RECOVERY_DIRECTORY)
            .join(&transaction);

        let name = "voboost-cluster-daemon";
        let helper = captured.remove(name).unwrap();
        assert!(retain(root.path(), &transaction, &descriptor, &captured).is_err());
        assert!(!handoff.join(INSTALL_SETUP_FILE).exists());
        captured.insert(name.into(), helper.clone());
        for _ in 0..2 {
            retain(root.path(), &transaction, &descriptor, &captured).unwrap();
        }
        assert_eq!(fs::read(handoff.join(name)).unwrap(), helper);
        assert_eq!(
            fs::read(handoff.join(INSTALL_SETUP_FILE)).unwrap(),
            b"verified setup"
        );
        assert_eq!(
            fs::metadata(handoff.join(INSTALL_SETUP_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!handoff.join("voboost-app.apk").exists());
        captured.insert(INSTALL_SETUP_FILE.into(), b"replacement setup".to_vec());
        assert!(retain(root.path(), &transaction, &descriptor, &captured).is_err());
    }
}
