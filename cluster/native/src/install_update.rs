//! Locked activation of a signed Cluster release on an installed pair.

use super::*;
use ed25519_dalek::VerifyingKey;
use voboost_contract_core::{
    install_layout::{INSTALL, TRANSACTIONS},
    product_update::verify_transition,
    qnx_update::{Release, UpdateReceipt, UpdateRequest},
    MAX_DOCUMENT_BYTES,
};

const JOURNAL: &str = "product-update.json";
const FENCE: &str = "product-update.fence";
const STAGE: &str = "update-source";
const REQUEST: &str = "update-request.bin";
const COMMITTED: &str = "update-committed.bin";
const ACTIVE: &str = "update-active.bin";
const NEXT_BIN: &str = "bin-update-next";
const OLD_BIN: &str = "bin-update-previous";
const MAX_JOURNAL: usize = 3 * MAX_DOCUMENT_BYTES;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    request: UpdateRequest,
    previous: Installation,
    candidate: Installation,
    committed_boot: Option<String>,
}

fn read_journal(install: &Dir) -> Result<Option<Journal>> {
    if !install.exists(JOURNAL)? {
        return Ok(None);
    }
    let journal: Journal =
        parse_canonical(&install.read(JOURNAL, MAX_JOURNAL, 0o600)?, MAX_JOURNAL)?;
    if journal.schema_version != 1
        || release(&journal.previous) != journal.request.previous
        || release(&journal.candidate) != journal.request.candidate
        || journal
            .committed_boot
            .as_deref()
            .is_some_and(|boot| !digest(boot))
    {
        return Err("QNX release update journal authority differs".into());
    }
    Ok(Some(journal))
}

fn save_journal(install: &Dir, journal: &Journal) -> Result<()> {
    let bytes = ascii_json(journal)?;
    if bytes.len() > MAX_JOURNAL {
        return Err("QNX release update journal exceeds bound".into());
    }
    install.write(JOURNAL, &bytes, 0o600)
}

fn transaction(install: &Dir, id: &str) -> Result<Dir> {
    if !digest(id) {
        return Err("invalid QNX release update transaction".into());
    }
    install.existing_child(TRANSACTIONS)?.existing_child(id)
}

fn release(proof: &Installation) -> Release {
    Release {
        manifest: proof.release_manifest_sha256.clone(),
        catalog: proof.catalog_sha256.clone(),
    }
}

fn require_release(manifest: &Manifest, expected: &Release) -> Result<()> {
    if manifest.digest()? != expected.manifest
        || manifest.agent_catalog_sha256()? != expected.catalog
    {
        return Err("QNX signed product release differs from update authority".into());
    }
    Ok(())
}

fn helper(executable: &str, id: &str) -> Result<(Config, Dir, Dir, crate::operation::Lock)> {
    let parent = crate::bootstrap::bootstrap_parent(executable, id)?;
    let root = parent.existing_child("voboost")?;
    let config = crate::service::bootfile("/var/voboost/boot.json")?;
    if root.path != config.root {
        return Err("QNX release update root differs".into());
    }
    let image = crate::bootstrap::protected_input(executable, 32 * 1024 * 1024, true)?;
    native_footer(
        &image,
        NativeExecutableRole::Daemon,
        &ProductRoots::default().executable,
    )?;
    let lock = crate::operation::Lock::wait_existing(&root)?;
    if root.exists("restore.lock")? || root.exists("uninstall-intent.json")? {
        return Err("QNX removal is already in progress".into());
    }
    let install = root.child(INSTALL)?;
    Ok((config, root, install, lock))
}

pub(crate) fn prepare(executable: &str, id: &str) -> Result<()> {
    let (_, _, install, _lock) = helper(executable, id)?;
    install.child(TRANSACTIONS)?.child(id)?.child(STAGE)?;
    Ok(())
}

fn authenticate(config: &Config, tx: &Dir, id: &str) -> Result<UpdateRequest> {
    let key = VerifyingKey::from_bytes(&crate::key(&config.android_public_key)?)
        .map_err(|_| "QNX update Android verification key invalid")?;
    let envelope = tx.read(REQUEST, MAX_DOCUMENT_BYTES, 0o600)?;
    let request = UpdateRequest::verify(&envelope, &key)?;
    if request.pair_id != config.pair_id
        || request.authority_epoch != config.authority_epoch
        || request.transaction_id != id
    {
        return Err("QNX release update pairing differs".into());
    }
    Ok(request)
}

fn prior_is_active(install: &Dir, journal: &Journal, config: &Config) -> Result<bool> {
    let tx = transaction(install, &journal.request.transaction_id)?;
    if !tx.exists(ACTIVE)? {
        return Ok(false);
    }
    let receipt = UpdateReceipt::verify(
        &tx.read(ACTIVE, MAX_DOCUMENT_BYTES, 0o600)?,
        &signing_key(config)?.verifying_key(),
        &journal.request,
    )?;
    Ok(receipt.active() && Some(receipt.previous_boot) == journal.committed_boot)
}

fn installation(root: &Dir) -> Result<Installation> {
    parse_canonical(&crate::install_layout::read_state(root)?, 65536)
}

fn verify_bin(bin: &Dir, proof: &Installation, roots: &ProductRoots) -> Result<Manifest> {
    let (manifest, _, files) = bundle(bin, roots, false)?;
    require_release(&manifest, &release(proof))?;
    if bundle_identities(&files) != proof.files {
        return Err("QNX release update installed inventory differs".into());
    }
    let mut names = bin.observe_names()?;
    names.sort_unstable();
    if names.iter().ne(files.keys()) {
        return Err("QNX release update contains unknown native bin members".into());
    }
    for (name, bytes) in &files {
        if bin.read(name, bytes.len(), installed_artifact_mode(name))? != *bytes {
            return Err("QNX release update installed mode or bytes differ".into());
        }
    }
    Ok(manifest)
}

fn switch_bin(
    root: &Dir,
    journal: &Journal,
    files: &BTreeMap<String, Vec<u8>>,
    roots: &ProductRoots,
) -> Result<()> {
    // For a retry after the second rename, the candidate already occupies bin.
    // Both names are on the protected /var filesystem, so each rename is durable.
    if root.exists(OLD_BIN)? {
        verify_bin(&root.existing_child(OLD_BIN)?, &journal.previous, roots)?;
        if root.exists("bin")? {
            if root.exists(NEXT_BIN)? {
                return Err("QNX release update has ambiguous bin directories".into());
            }
            verify_bin(&root.existing_child("bin")?, &journal.candidate, roots)?;
            return Ok(());
        }
    } else {
        verify_bin(&root.existing_child("bin")?, &journal.previous, roots)?;
    }
    let next = root.child(NEXT_BIN)?;
    for name in next.observe_names()? {
        if files.contains_key(&name) {
            continue;
        }
        if !name.strip_prefix(".write-").is_some_and(digest) {
            return Err("QNX release update staging contains an unknown member".into());
        }
        next.unlink_file(&name)?;
    }
    for (name, bytes) in files {
        next.write(name, bytes, installed_artifact_mode(name))?;
    }
    verify_bin(&next, &journal.candidate, roots)?;
    if !root.exists(OLD_BIN)? {
        root.rename("bin", OLD_BIN)?;
    }
    root.rename(NEXT_BIN, "bin")?;
    verify_bin(&root.existing_child("bin")?, &journal.candidate, roots)?;
    Ok(())
}

pub(crate) fn apply(executable: &str, id: &str) -> Result<()> {
    let (config, root, install, _lock) = helper(executable, id)?;
    let tx = transaction(&install, id)?;
    let request = authenticate(&config, &tx, id)?;
    let signer = signing_key(&config)?;
    let roots = ProductRoots::default();
    let previous_journal = read_journal(&install)?;
    let mut journal = match previous_journal {
        Some(journal) if journal.request == request => journal,
        previous => {
            if tx.exists(COMMITTED)? || tx.exists(ACTIVE)? {
                return Err("QNX release update transaction was already committed".into());
            }
            if let Some(journal) = previous {
                if !prior_is_active(&install, &journal, &config)? {
                    return Err("another QNX release update is unresolved".into());
                }
            }
            let previous = installation(&root)?;
            if release(&previous) != request.previous {
                return Err("QNX release update predecessor differs".into());
            }
            super::supervisor_installation(&config)?;
            let old = verify_bin(&root.existing_child("bin")?, &previous, &roots)?;
            let (manifest, _, files) = bundle(&tx.existing_child(STAGE)?, &roots, false)?;
            require_release(&manifest, &request.candidate)?;
            verify_transition(&old.release_identity, &manifest.release_identity, true)?;
            if root.exists(OLD_BIN)? {
                crate::fs::purge_private_tree(&root.existing_child(OLD_BIN)?)?;
            }
            if root.exists(NEXT_BIN)? {
                return Err("foreign QNX release update staging directory".into());
            }
            let mut candidate = previous.clone();
            candidate.release_manifest_sha256 = request.candidate.manifest.clone();
            candidate.catalog_sha256 = request.candidate.catalog.clone();
            candidate.files = bundle_identities(&files);
            let journal = Journal {
                schema_version: 1,
                request,
                previous,
                candidate,
                committed_boot: None,
            };
            save_journal(&install, &journal)?;
            journal
        }
    };
    if journal.committed_boot.is_none() {
        let (manifest, _, files) = bundle(&tx.existing_child(STAGE)?, &roots, false)?;
        require_release(&manifest, &journal.request.candidate)?;
        if bundle_identities(&files) != journal.candidate.files {
            return Err("QNX retained update source differs".into());
        }
        install.write(FENCE, journal.request.transaction_id.as_bytes(), 0o600)?;
        crate::supervisor_delivery::revoke(&root)?;
        switch_bin(&root, &journal, &files, &roots)?;
        crate::install_layout::write_state(&root, &ascii_json(&journal.candidate)?)?;
        super::supervisor_installation(&config)?;
        crate::fs::prepare_boot_identity(&config.boot_identity_file, &config.pair_id, root.owner)?;
        journal.committed_boot = Some(crate::fs::read_boot_identity(
            &config.boot_identity_file,
            &config.pair_id,
            root.owner,
        )?);
        save_journal(&install, &journal)?;
    }
    let boot = journal
        .committed_boot
        .ok_or("QNX release update commit boot unavailable")?;
    tx.write(
        COMMITTED,
        &UpdateReceipt {
            schema_version: 1,
            request: journal.request,
            previous_boot: boot.clone(),
            boot,
            daemon_epoch: None,
        }
        .sign(&signer)?,
        0o600,
    )
}

pub(crate) fn require_startable(root: &Dir) -> Result<()> {
    if root.exists(INSTALL)?
        && read_journal(&root.existing_child(INSTALL)?)?
            .is_some_and(|journal| journal.committed_boot.is_none())
    {
        return Err("QNX release update has an uncommitted payload switch".into());
    }
    Ok(())
}

pub(crate) fn require_serving(authority: &crate::engine::Authority) -> Result<()> {
    let root = &authority.root;
    if root.exists(INSTALL)? && root.existing_child(INSTALL)?.exists(FENCE)? {
        return Err("QNX release update has fenced the resident until the next boot".into());
    }
    Ok(())
}

pub(crate) fn require_removable(root: &Dir, config: &Config) -> Result<()> {
    if root.exists(INSTALL)? {
        let install = root.existing_child(INSTALL)?;
        if let Some(journal) = read_journal(&install)? {
            if !prior_is_active(&install, &journal, config)? {
                return Err("QNX release update must activate before removal".into());
            }
        }
    }
    Ok(())
}

pub(crate) fn observe_started(authority: &crate::engine::Authority) -> Result<()> {
    let root = &authority.root;
    if !root.exists(INSTALL)? {
        return Ok(());
    }
    let install = root.existing_child(INSTALL)?;
    let Some(journal) = read_journal(&install)? else {
        return Ok(());
    };
    let Some(boot) = journal.committed_boot else {
        return Err("QNX release update switch remains uncommitted".into());
    };
    if boot == authority.boot_id {
        return Ok(());
    }
    let tx = transaction(&install, &journal.request.transaction_id)?;
    let pid = unsafe { libc::getpid() } as u64;
    if crate::elf::process_path(pid)? != format!("{}/bin/voboost-cluster-daemon", root.path)
        || journal.request.pair_id != authority.config.pair_id
        || journal.request.authority_epoch != authority.config.authority_epoch
        || authenticate(&authority.config, &tx, &journal.request.transaction_id)? != journal.request
        || ascii_json(&installation(root)?)? != ascii_json(&journal.candidate)?
    {
        return Err("QNX release update daemon or installed identity differs".into());
    }
    crate::supervisor_delivery::require_installed_marker(authority)?;
    verify_bin(
        &root.existing_child("bin")?,
        &journal.candidate,
        &ProductRoots::default(),
    )?;
    let fenced = install.exists(FENCE)?;
    if fenced && install.read(FENCE, 64, 0o600)? != journal.request.transaction_id.as_bytes() {
        return Err("QNX release update fence transaction differs".into());
    }
    let active = tx.write(
        ACTIVE,
        &UpdateReceipt {
            schema_version: 1,
            request: journal.request,
            previous_boot: boot,
            boot: authority.boot_id.clone(),
            daemon_epoch: Some(authority.daemon_epoch.clone()),
        }
        .sign(&signing_key(&authority.config)?)?,
        0o600,
    );
    active?;
    if fenced {
        install.unlink_file(FENCE)?;
    }
    if tx.exists(STAGE)? {
        crate::fs::purge_private_tree(&tx.existing_child(STAGE)?)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/install_update.rs"]
mod tests;
