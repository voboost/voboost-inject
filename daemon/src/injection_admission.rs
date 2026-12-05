//! Reader of the operator admission record. The resident owner is the only
//! writer; this host reads the record again before every poll pass.
use crate::secure_fs::Directory;
use std::io;
#[cfg(not(test))]
use std::path::Path;
use voboost_shared::injection_admission::{self, FILE, MAX_BYTES};

/// Admission held by the record of one trusted run directory in `boot_id`.
/// An absent record admits; a record of another boot is ignored.
pub(crate) fn paused_in(run: &Directory, boot_id: &str) -> Result<bool, String> {
    let record = match run.read_trusted(FILE, MAX_BYTES, 0o600) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("read {FILE}: {error}")),
    };
    injection_admission::paused(record.as_deref(), boot_id)
}

#[cfg(not(test))]
fn boot() -> Result<String, String> {
    // Production always uses the kernel's canonical boot identity without a
    // fallback. Host unit fixtures call `paused_in` with their own boot id.
    crate::operation_contract::current_boot_id()
}

/// Admission of the installed root zone in the running boot. Host unit
/// fixtures have no installed zone and therefore never hold admissions.
pub(crate) fn current() -> Result<bool, String> {
    #[cfg(test)]
    {
        Ok(false)
    }
    #[cfg(not(test))]
    {
        current_at_installed_root()
    }
}

#[cfg(not(test))]
fn current_at_installed_root() -> Result<bool, String> {
    let root = Directory::open(Path::new(crate::config::ROOT_ZONE))
        .map_err(|error| format!("open {}: {error}", crate::config::ROOT_ZONE))?;
    root.validate_owner_mode(0, 0, 0o755)
        .map_err(|error| error.to_string())?;
    let run = root
        .open_child("run")
        .map_err(|error| format!("open {}: {error}", crate::config::RUN_DIR))?;
    run.validate_owner_mode(0, 0, crate::config::RUN_DIR_MODE)
        .map_err(|error| error.to_string())?;
    paused_in(&run, &boot()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const A: &str = "11111111-1111-4111-8111-111111111111";
    const B: &str = "22222222-2222-4222-8222-222222222222";

    fn run() -> (tempfile::TempDir, Directory) {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = Directory::open(root.path())
            .unwrap()
            .open_or_create_child_with_mode("run", 0o755)
            .unwrap();
        (root, run)
    }

    #[test]
    fn absent_foreign_boot_and_resumed_records_admit_new_work() {
        let (_root, run) = run();
        assert!(!paused_in(&run, A).unwrap());
        run.write_atomic(
            FILE,
            &voboost_shared::injection_admission::Admission::new(true, A, 3)
                .unwrap()
                .encode()
                .unwrap(),
            0o600,
        )
        .unwrap();
        // The owner wrote this hold for boot A: boot A waits, boot B ignores it.
        assert!(paused_in(&run, A).unwrap());
        assert!(!paused_in(&run, B).unwrap());
        run.write_atomic(
            FILE,
            &voboost_shared::injection_admission::Admission::new(false, A, 4)
                .unwrap()
                .encode()
                .unwrap(),
            0o600,
        )
        .unwrap();
        assert!(!paused_in(&run, A).unwrap());
    }

    #[test]
    fn untrusted_or_noncanonical_record_is_an_error_not_a_hold() {
        let (root, run) = run();
        run.write_atomic(FILE, br#"{"schemaVersion":1,"paused":true}"#, 0o600)
            .unwrap();
        assert!(paused_in(&run, A).is_err());
        run.write_atomic(FILE, &vec![b'{'; MAX_BYTES + 1], 0o600)
            .unwrap();
        assert!(paused_in(&run, A).is_err());
        run.write_atomic(
            FILE,
            &voboost_shared::injection_admission::Admission::new(true, A, 0)
                .unwrap()
                .encode()
                .unwrap(),
            0o600,
        )
        .unwrap();
        std::fs::set_permissions(
            root.path().join("run").join(FILE),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(paused_in(&run, A).is_err());
        run.unlink(FILE).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", root.path().join("run").join(FILE)).unwrap();
        assert!(paused_in(&run, A).is_err());
    }
}
