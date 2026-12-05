//! The standalone Android 9 verifier needs the platform ICU data file.
//! A private copy lets ICU enumerate its input without listing system directories.

use crate::secure_fs::Directory;
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

const DATA_FILE: &str = "icudt60l.dat";
const SOURCE_RECORD: &str = "source.json";
const MAX_DATA_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(target_os = "android")]
pub(super) fn prepare() -> io::Result<Option<&'static str>> {
    use voboost_contract::runtime_owner::{RUN_DIR, RUN_DIR_MODE};

    let source_path = Path::new("/system/usr/icu").join(DATA_FILE);
    let source = match open_source(&source_path) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let runtime = Directory::open(Path::new(RUN_DIR))?;
    runtime.validate_owner_mode(0, 0, RUN_DIR_MODE)?;
    publish(&runtime, source, 0)?;
    Ok(Some(concat!("/data/voboost/run", "/icu")))
}

fn open_source(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    device: u64,
    inode: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Source {
    fn verify(metadata: Metadata, owner: u32) -> io::Result<Self> {
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != owner
            || metadata.mode() & 0o022 != 0
            || !(1..=MAX_DATA_BYTES).contains(&metadata.len())
        {
            return Err(io::Error::other("unsafe platform ICU data file"));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            bytes: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

fn publish(runtime: &Directory, mut file: File, owner: u32) -> io::Result<()> {
    let source = Source::verify(file.metadata()?, owner)?;
    let directory = runtime.open_or_create_private_child("icu")?;
    let _lock = directory.lock_transaction(Duration::from_secs(5))?;
    directory.validate_optional_trusted_file(DATA_FILE, 0o400)?;
    let recorded = match directory.read_trusted(SOURCE_RECORD, 512, 0o600) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(io::Error::other)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if recorded.as_ref() == Some(&source)
        && directory
            .metadata_trusted(DATA_FILE, 0o400)
            .is_ok_and(|(_, bytes)| bytes == source.bytes)
    {
        return Ok(());
    }
    let mut bytes = Vec::with_capacity(source.bytes as usize);
    (&mut file).take(source.bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != source.bytes || bytes.get(2..4) != Some(&[0xda, 0x27]) {
        return Err(io::Error::other("platform ICU data header or size differs"));
    }
    directory.write_atomic_with(DATA_FILE, &bytes, 0o400, || {
        if Source::verify(file.metadata()?, owner)? != source {
            return Err(io::Error::other("platform ICU data changed"));
        }
        Ok(())
    })?;
    directory.write_atomic(
        SOURCE_RECORD,
        &serde_json::to_vec(&source).map_err(io::Error::other)?,
        0o600,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn keeps_one_protected_copy_and_refreshes_from_the_stock_inode() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = Directory::open(temp.path()).unwrap();
        let source = temp.path().join(DATA_FILE);
        let uid = unsafe { libc::geteuid() };
        let first = b"\x20\x00\xda\x27stock one";
        let second = b"\x20\x00\xda\x27stock two";
        fs::write(&source, first).unwrap();
        publish(&runtime, open_source(&source).unwrap(), uid).unwrap();
        let cache = runtime.open_child("icu").unwrap();
        let original = cache.metadata_trusted(DATA_FILE, 0o400).unwrap();
        publish(&runtime, open_source(&source).unwrap(), uid).unwrap();
        assert_eq!(cache.metadata_trusted(DATA_FILE, 0o400).unwrap(), original);
        let replacement = temp.path().join("stock-replacement");
        fs::write(&replacement, second).unwrap();
        fs::rename(&replacement, &source).unwrap();
        publish(&runtime, open_source(&source).unwrap(), uid).unwrap();
        assert_eq!(cache.read_trusted(DATA_FILE, 512, 0o400).unwrap(), second);
        let copied = temp.path().join("icu").join(DATA_FILE);
        fs::remove_file(&copied).unwrap();
        symlink(&source, &copied).unwrap();
        assert!(publish(&runtime, open_source(&source).unwrap(), uid).is_err());
        assert!(copied.symlink_metadata().unwrap().is_symlink());
    }
}
