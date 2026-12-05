use super::*;
use ed25519_dalek::Signer;
use voboost_contract_core::release::{restorable_closure_sha256, RestoreDocument};

fn signed_bundle(
    release: &str,
    mut files: BTreeMap<String, Vec<u8>>,
) -> (Manifest, BTreeMap<String, Vec<u8>>) {
    let mut manifest = Manifest::parse(&files["voboost.json"]).unwrap();
    manifest.release_identity = release.into();
    for artifact in &mut manifest.artifacts {
        if let Some(bytes) = files.get(&artifact.file) {
            artifact.size = bytes.len() as u64;
            artifact.sha256 = hash(bytes);
        }
    }
    let restore = RestoreDocument {
        schema_version: 1,
        release_identity: release.into(),
        source_definition_sha256: "c".repeat(64),
        restorable_closure_sha256: restorable_closure_sha256(&manifest).unwrap(),
    };
    let restore_bytes = ascii_json(&restore).unwrap();
    let restore_seed =
        hex::decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7").unwrap();
    let restore_key = SigningKey::from_bytes(&restore_seed.try_into().unwrap());
    assert_eq!(
        restore_key.verifying_key().to_bytes(),
        crate::roots::RESTORE
    );
    let restore_signature = restore_key.sign(&restore_bytes).to_bytes().to_vec();
    files.insert("restore.json".into(), restore_bytes);
    files.insert("restore.json.sig".into(), restore_signature);
    for artifact in manifest.artifacts.iter_mut().filter(|artifact| {
        matches!(
            artifact.role,
            ArtifactRole::RestoreAuthorization | ArtifactRole::RestoreSignature
        )
    }) {
        let bytes = &files[&artifact.file];
        artifact.size = bytes.len() as u64;
        artifact.sha256 = hash(bytes);
    }
    let release_bytes = manifest.canonical_bytes().unwrap();
    let release_key = SigningKey::from_bytes(&[12; 32]);
    files.insert(
        "voboost.json.sig".into(),
        release_key.sign(&release_bytes).to_bytes().to_vec(),
    );
    files.insert("voboost.json".into(), release_bytes);
    (manifest, files)
}

fn proof(manifest: &Manifest, files: &BTreeMap<String, Vec<u8>>) -> Installation {
    Installation {
        schema_version: 1,
        bootfile: "/var/voboost/boot.json".into(),
        startup_file: "/scripts/startup_cluster.sh".into(),
        original_sha256: "a".repeat(64),
        installed_sha256: "b".repeat(64),
        startup_mode: 0o755,
        release_manifest_sha256: manifest.digest().unwrap(),
        catalog_sha256: manifest.agent_catalog_sha256().unwrap().into(),
        files: bundle_identities(files),
        supervisor_config: None,
    }
}

fn write_members(dir: &Dir, files: &BTreeMap<String, Vec<u8>>) {
    for (name, bytes) in files {
        dir.write(name, bytes, installed_artifact_mode(name))
            .unwrap();
    }
}

#[test]
fn resumes_each_protected_bin_switch_cut_and_keeps_original_oem_backup() {
    for cut in [0, 1, 2] {
        let (_temp, config, roots, files, _, _) = crate::engine::tests::fixture();
        let root = Dir::open(&config.root, crate::fs::uid().unwrap()).unwrap();
        let (previous, prior) = signed_bundle("1.0.0-beta1", files.clone());
        let mut files = files;
        if cut != 0 {
            files.insert(
                "voboost-cluster-startup.sh".into(),
                b"# signed update\n".to_vec(),
            );
        }
        let (candidate, next) = signed_bundle("1.0.0-beta2", files);
        let previous = proof(&previous, &prior);
        let candidate = proof(&candidate, &next);
        let journal = Journal {
            schema_version: 1,
            request: UpdateRequest {
                schema_version: 1,
                pair_id: config.pair_id,
                authority_epoch: config.authority_epoch,
                transaction_id: "3".repeat(64),
                challenge: "4".repeat(64),
                previous: release(&previous),
                candidate: release(&candidate),
            },
            previous,
            candidate,
            committed_boot: None,
        };
        assert_eq!(
            journal.request.previous.catalog,
            journal.request.candidate.catalog
        );
        root.write("startup.original", b"first OEM startup", 0o600)
            .unwrap();
        write_members(&root.child("bin").unwrap(), &prior);
        if cut > 0 {
            write_members(&root.child(NEXT_BIN).unwrap(), &next);
            root.rename("bin", OLD_BIN).unwrap();
        }
        if cut > 1 {
            root.rename(NEXT_BIN, "bin").unwrap();
        }
        switch_bin(&root, &journal, &next, &roots).unwrap();
        verify_bin(
            &root.existing_child("bin").unwrap(),
            &journal.candidate,
            &roots,
        )
        .unwrap();
        verify_bin(
            &root.existing_child(OLD_BIN).unwrap(),
            &journal.previous,
            &roots,
        )
        .unwrap();
        assert!(!root.exists(NEXT_BIN).unwrap());
        assert_eq!(
            root.read("startup.original", 64, 0o600).unwrap(),
            b"first OEM startup"
        );
    }
}
