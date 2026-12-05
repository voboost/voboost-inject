//! Bounded transfers through the OEM qconn file service.
use crate::{Error, Qconn, TypedQconn};
use std::io::{Read, Write};

// QNX Neutrino flags. The client may be built for a different OS.
pub const NOFOLLOW: u32 = 0o010000;
const CREATE_EXCLUSIVE: u32 = 0o000001 | 0o000400 | 0o002000 | NOFOLLOW;
const READ_WRITE: u32 = 0o000002 | NOFOLLOW;
pub const MAX_BOOTSTRAP_ARTIFACT: usize = 31024 * 1024;

pub fn read_file<R: Read, W: Write>(
    wire: &mut Qconn<R, W>,
    path: &str,
    maximum: usize,
) -> Result<Vec<u8>, String> {
    read_file_typed(wire.typed(), path, maximum).map_err(String::from)
}

pub fn read_file_typed<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
    maximum: usize,
) -> Result<Vec<u8>, Error> {
    read(wire, path, maximum, 0o100000)
}

pub fn read_boot_identity<R: Read, W: Write>(
    wire: &mut Qconn<R, W>,
    path: &str,
) -> Result<Vec<u8>, String> {
    read_boot_identity_typed(wire.typed(), path).map_err(String::from)
}

pub fn read_boot_identity_typed<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
) -> Result<Vec<u8>, Error> {
    // QNX represents POSIX shared-memory objects as S_IFNAM.
    read(wire, path, 65, 0o050000)
}

fn read<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
    maximum: usize,
    kind: u64,
) -> Result<Vec<u8>, Error> {
    let (fd, mode, size) = wire
        .open(path, NOFOLLOW, 0)
        .map_err(|error| error.context("QNX protected open"))?;
    let result = (|| {
        if mode & 0o170000 != kind || mode & 0o077 != 0 || size > maximum as u64 {
            return Err(Error::rejected(format!(
                "QNX protected file metadata differs: mode {mode:#o}, expected type {kind:#o}, size {size}, limit {maximum} bytes"
            )));
        }
        let mut bytes = Vec::with_capacity(size as usize);
        while bytes.len() < size as usize {
            let offset = bytes.len();
            let count = (size as usize - offset).min(65536);
            let chunk = wire.read(fd, offset as u64, count).map_err(|error| {
                error.context(format!(
                    "QNX protected read at offset {offset} for {count} bytes"
                ))
            })?;
            if chunk.len() != count {
                return Err(Error::rejected(format!(
                    "QNX protected short read at offset {offset}: expected {count} bytes, received {}",
                    chunk.len()
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    })();
    let closed = wire
        .close(fd)
        .map_err(|error| error.context("QNX protected close"));
    result.and_then(|bytes| closed.map(|()| bytes))
}

pub fn upload_file<R: Read, W: Write>(
    wire: &mut Qconn<R, W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
    maximum: usize,
) -> Result<(), String> {
    upload_file_typed(wire.typed(), path, bytes, mode, maximum).map_err(String::from)
}

pub fn upload_file_typed<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
    maximum: usize,
) -> Result<(), Error> {
    check_upload_bounds(bytes, mode, maximum)?;
    let (fd, actual_mode, size) = wire.open(path, CREATE_EXCLUSIVE, mode)?;
    let result: Result<(), Error> = (|| {
        if actual_mode & 0o170000 != 0o100000 || actual_mode & 0o777 != mode as u64 || size != 0 {
            return Err(Error::rejected("QNX new file metadata differs"));
        }
        wire.chown_root(fd)?;
        wire.chmod(fd, mode)?;
        write_suffix(wire, fd, bytes, 0)
    })();
    let closed = wire.close(fd);
    result?;
    closed?;
    verify_readback(wire, path, bytes)
}

/// Resume a file in the exact protected transaction to which it belongs.
/// Length and the entire current prefix must match before sending any bytes.
pub fn upload_resumable<R: Read, W: Write>(
    wire: &mut Qconn<R, W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
    maximum: usize,
) -> Result<(), String> {
    upload_resumable_typed(wire.typed(), path, bytes, mode, maximum).map_err(String::from)
}

pub fn upload_resumable_typed<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
    maximum: usize,
) -> Result<(), Error> {
    check_upload_bounds(bytes, mode, maximum)?;
    if wire.probe_absent(path, NOFOLLOW)? {
        return upload_file_typed(wire, path, bytes, mode, maximum);
    }
    let (fd, actual_mode, size) = wire.open(path, READ_WRITE, 0)?;
    let result: Result<bool, Error> = (|| {
        if actual_mode & 0o177777 != (0o100000 | u64::from(mode)) || size > bytes.len() as u64 {
            return Err(Error::rejected("QNX retained upload metadata differs"));
        }
        let size = size as usize;
        for (index, expected) in bytes[..size].chunks(65536).enumerate() {
            let mut observed = wire.read(fd, (index * 65536) as u64, expected.len())?;
            let equal = observed == expected;
            observed.fill(0);
            if !equal {
                return Err(Error::rejected("QNX retained upload prefix differs"));
            }
        }
        if size < bytes.len() {
            wire.chown_root(fd)?;
            write_suffix(wire, fd, bytes, size)?;
        }
        Ok(size < bytes.len())
    })();
    let closed = wire.close(fd);
    let written = result?;
    closed?;
    if written {
        verify_readback(wire, path, bytes)?;
    }
    Ok(())
}

fn check_upload_bounds(bytes: &[u8], mode: u32, maximum: usize) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > maximum || !matches!(mode, 0o600 | 0o700) {
        return Err(Error::rejected("QNX bootstrap upload bounds rejected"));
    }
    Ok(())
}

fn write_suffix<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    fd: u64,
    bytes: &[u8],
    start: usize,
) -> Result<(), Error> {
    for (index, chunk) in bytes[start..].chunks(65536).enumerate() {
        wire.write(fd, (start + index * 65536) as u64, chunk)?;
    }
    Ok(())
}

fn verify_readback<R: Read, W: Write>(
    wire: &mut TypedQconn<R, W>,
    path: &str,
    bytes: &[u8],
) -> Result<(), Error> {
    let mut observed = read_file_typed(wire, path, bytes.len())?;
    let equal = observed == bytes;
    observed.fill(0);
    if !equal {
        return Err(Error::rejected("QNX bootstrap byte readback differs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn open_metadata_uses_qnx_mode_and_length_not_a_guessed_device_id() {
        let mut sent = Vec::new();
        let input =
            b"o:3:8180:4:\"/var/a\"\r\n<qconn-file> o:4:4:0\r\nDATA<qconn-file> o\r\n<qconn-file> ";
        let mut wire = Qconn::new(Cursor::new(input), &mut sent);
        assert_eq!(read_file(&mut wire, "/var/a", 4).unwrap(), b"DATA");
        assert_eq!(sent, b"o:\"/var/a\":1000:0\nr:3:0:4\nc:3\n");
        let mut sent = Vec::new();
        let mut wire = Qconn::new(
            Cursor::new(b"o:3:81ff:4:\"/var/a\"\r\n<qconn-file> o\r\n<qconn-file> "),
            &mut sent,
        );
        assert!(read_file(&mut wire, "/var/a", 4).is_err());
        assert_eq!(sent, b"o:\"/var/a\":1000:0\nc:3\n");
    }
    #[test]
    fn protected_read_reports_the_failed_stage_without_dumping_file_bytes() {
        let cases = [
            (
                "e:No such file or directory\r\n<qconn-file> ",
                "open",
                "errno 2",
            ),
            (
                "o:3:81ff:4:\"/var/a\"\r\n<qconn-file> o\r\n<qconn-file> ",
                "metadata",
                "mode 0o100777",
            ),
            (
                "o:3:8180:4:\"/var/a\"\r\n<qconn-file> o:2:2:0\r\nXY<qconn-file> o\r\n<qconn-file> ",
                "read at offset 0",
                "expected 4 bytes, received 2",
            ),
            (
                "o:3:8180:4:\"/var/a\"\r\n<qconn-file> o:4:4:0\r\nDATA<qconn-file> e:1\r\n<qconn-file> ",
                "close",
                "errno 1",
            ),
        ];
        for (input, stage, detail) in cases {
            let mut wire = Qconn::new(Cursor::new(input), Vec::new());
            let error = read_file(&mut wire, "/var/a", 4).unwrap_err();
            assert!(error.contains(stage) && error.contains(detail), "{error}");
            assert!(!error.contains("DATA") && !error.contains("XY"), "{error}");
        }
    }

    #[test]
    fn boot_identity_requires_the_protected_qnx_shared_memory_type() {
        let path = "/dev/shmem/voboost-supervisor-boot";
        let token = "a".repeat(64);
        let input = format!(
            "o:3:5180:41:\"{path}\"\r\n<qconn-file> o:41:41:0\r\n{token}\n<qconn-file> o\r\n<qconn-file> "
        );
        let mut wire = Qconn::new(Cursor::new(input.as_bytes()), Vec::new());
        let observed = read_boot_identity(&mut wire, path).unwrap();
        assert_eq!(observed, format!("{token}\n").as_bytes());
        for mode in ["8180", "51ff"] {
            let input = format!("o:3:{mode}:41:\"{path}\"\r\n<qconn-file> o\r\n<qconn-file> ");
            let mut wire = Qconn::new(Cursor::new(input.as_bytes()), Vec::new());
            assert!(read_boot_identity(&mut wire, path).is_err());
        }
    }
    #[test]
    fn exclusive_upload_sets_root_protection_and_requires_exact_readback() {
        for observed in ["DATA", "FAIL"] {
            let input = format!(
                "o:3:81c0:0:\"/tmp/a\"\r\n<qconn-file> o\r\n<qconn-file> o\r\n<qconn-file> o:4:4\r\n<qconn-file> o\r\n<qconn-file> o:4:81c0:4:\"/tmp/a\"\r\n<qconn-file> o:4:4:0\r\n{observed}<qconn-file> o\r\n<qconn-file> "
            );
            let mut sent = Vec::new();
            let mut wire = Qconn::new(Cursor::new(input), &mut sent);
            assert_eq!(
                upload_file(&mut wire, "/tmp/a", b"DATA", 0o700, 4).is_ok(),
                observed == "DATA"
            );
            assert_eq!(sent, b"o:\"/tmp/a\":1501:1c0\nu:3:0:0\na:3:1c0\nw:3:0:4:0\nDATAc:3\no:\"/tmp/a\":1000:0\nr:4:0:4\nc:4\n");
        }
    }

    #[test]
    fn resumed_upload_checks_prefix_and_appends_only_missing_bytes() {
        for (prefix, expected_success, suffix) in
            [("DA", true, "TA"), ("DI", false, ""), ("DATA", true, "")]
        {
            let size = prefix.len();
            let mut input = format!(
                "o:3:8180:{size:x}:\"/var/a\"\r\n<qconn-file> o\r\n<qconn-file> o:4:8180:{size:x}:\"/var/a\"\r\n<qconn-file> o:{size:x}:{size:x}:0\r\n{prefix}<qconn-file> "
            );
            let mut expected =
                format!("o:\"/var/a\":1000:0\nc:3\no:\"/var/a\":1002:0\nr:4:0:{size:x}\n");
            if suffix.is_empty() {
                input.push_str("o\r\n<qconn-file> ");
                expected.push_str("c:4\n");
            } else {
                input.push_str("o\r\n<qconn-file> o:2:4\r\n<qconn-file> o\r\n<qconn-file> o:5:8180:4:\"/var/a\"\r\n<qconn-file> o:4:4:0\r\nDATA<qconn-file> o\r\n<qconn-file> ");
                expected.push_str("u:4:0:0\nw:4:2:2:0\nTAc:4\no:\"/var/a\":1000:0\nr:5:0:4\nc:5\n");
            }
            let mut sent = Vec::new();
            let mut wire = Qconn::new(Cursor::new(input.as_bytes()), &mut sent);
            assert_eq!(
                upload_resumable(&mut wire, "/var/a", b"DATA", 0o600, 4).is_ok(),
                expected_success
            );
            assert_eq!(sent, expected.into_bytes());
        }
    }
}
