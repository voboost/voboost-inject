//! Shared inspection of the OEM filesystem used by the QNX bootstrap.

/// Check fixed OEM paths and mount metadata before a QNX bootstrap upload.
/// The return value indicates whether the caller also needs its read-only probe.
pub fn verify(
    mut observe: impl FnMut(&str, &[&str]) -> Result<Vec<u8>, String>,
) -> Result<bool, String> {
    let mut paths = vec!["/bin/ls", "-ldni"];
    paths.extend(METADATA.iter().map(|&(path, _)| path));
    metadata(&observe("/bin/ls", &paths)?)?;
    let root = observe("/bin/df", &["/bin/df", "-g", "/"])?;
    let root = root_mount(&root)?;
    for &(path, _) in METADATA {
        if matches!(path, "/" | "/var") {
            continue;
        }
        let observed = observe("/bin/df", &["/bin/df", "-g", path])?;
        if root_mount(&observed)? != root {
            return Err("QNX staging OEM path is on a different filesystem".into());
        }
    }
    let var = observe("/bin/df", &["/bin/df", "-g", "/var"])?;
    var_mount(&var, &root)?;
    Ok(root.is_readonly())
}

// QNX Neutrino <sys/statvfs.h>.
const ST_RDONLY: u64 = 0x01;
const ST_NOEXEC: u64 = 0x02;

const METADATA: &[(&str, &[&str])] = &[
    ("/", &["drwxrwxr-x", "drwxr-xr-x"]),
    ("/bin", &["drwxr-xr-x"]),
    ("/bin/df", &["-r-x------", "-r-xr-xr-x"]),
    ("/bin/ls", &["-r-x------", "-r-xr-xr-x"]),
    ("/scripts", &["drwxr-xr-x"]),
    ("/scripts/startup_cluster.sh", &["-r-xr-xr-x", "-rwxr-xr-x"]),
    ("/var", &["drwxrwxr-x"]),
];
fn metadata(bytes: &[u8]) -> Result<(), String> {
    let invalid = || "QNX staging metadata rejected".to_string();
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut lines = text.lines();
    for &(path, modes) in METADATA {
        let line = lines.next().ok_or_else(invalid)?;
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [inode, mode, links, "0", "0", size, _, _, _, name] = fields.as_slice() else {
            return Err(invalid());
        };
        if *name != path
            || !modes.contains(mode)
            || inode.parse::<u64>().ok().filter(|n| *n > 0).is_none()
            || size.parse::<u64>().ok().filter(|n| *n > 0).is_none()
            || links
                .parse::<u64>()
                .ok()
                .filter(|&n| if mode.starts_with('-') { n == 1 } else { n > 0 })
                .is_none()
        {
            return Err(invalid());
        }
    }
    if lines.next().is_some() {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct Mount<'a> {
    device: &'a str,
    path: &'a str,
    flags: u64,
    names: &'a str,
}

impl Mount<'_> {
    fn is_readonly(&self) -> bool {
        self.flags & ST_RDONLY != 0
    }
}

fn mount_record(text: &str) -> Option<Mount<'_>> {
    let mut lines = text.lines();
    let heading: Vec<_> = lines.next()?.split_ascii_whitespace().collect();
    let [device, path] = heading.as_slice() else {
        return None;
    };
    let device_tail = device.strip_prefix("/dev/")?;
    if device_tail.is_empty()
        || device_tail.split('/').any(|part| {
            part.is_empty()
                || matches!(part, "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    {
        return None;
    }
    lines.next()?.strip_prefix("    Blocks:")?;
    lines.next()?.strip_prefix("    Files :")?;
    if lines.next()? != "    Type  : qnx6" {
        return None;
    }
    let (flags, names) = lines
        .next()?
        .strip_prefix("    Flags : ")?
        .split_once(" [")?;
    let names = names.strip_suffix(']')?;
    if !(8..=16).contains(&flags.len())
        || !flags.bytes().all(|b| b.is_ascii_hexdigit())
        || !names
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b", -_".contains(&b))
    {
        return None;
    }
    if let Some(options) = lines.next() {
        options.strip_prefix("    Option: ")?;
        if lines.next().is_some() {
            return None;
        }
    }
    Some(Mount {
        device,
        path,
        flags: u64::from_str_radix(flags, 16).ok()?,
        names,
    })
}

fn root_mount(bytes: &[u8]) -> Result<Mount<'_>, String> {
    let invalid = || "QNX staging root filesystem rejected".to_string();
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mount = mount_record(text).ok_or_else(invalid)?;
    if mount.path != "/" || mount.flags & ST_NOEXEC != 0 {
        return Err(invalid());
    }
    Ok(mount)
}

fn var_mount(bytes: &[u8], root: &Mount<'_>) -> Result<(), String> {
    let invalid = || "QNX staging /var filesystem rejected".to_string();
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut records = text.split("\n\n");
    let var = records.next().and_then(mount_record).ok_or_else(invalid)?;
    if var.device == root.device
        || !matches!(var.path, "/var" | "/var/")
        || var.flags & (ST_RDONLY | ST_NOEXEC) != 0
        || var
            .names
            .split([',', ' '])
            .any(|name| matches!(name, "rdonly" | "noexec" | "nocreat"))
    {
        return Err(invalid());
    }
    // QNX pathname resolution may list the OEM lower layer.
    if let Some(lower) = records.next() {
        if root_mount(lower.as_bytes())? != *root || records.next().is_some() {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_requires_trusted_oem_paths_and_distinct_executable_var() {
        let listing = METADATA
            .iter()
            .map(|(path, modes)| format!("1 {} 1 0 0 4096 Nov 09 06:59 {path}\n", modes[0]))
            .collect::<String>();
        metadata(listing.as_bytes()).unwrap();
        for changed in [
            listing.replace("drwxrwxr-x", "drwxrwxrwx"),
            listing.replace("0 0 4096", "0 1 4096"),
            listing.replace("/scripts\n", "/scripts -> /log/scripts\n"),
            listing.replace("-r-x------ 1", "-r-x------ 2"),
        ] {
            assert!(metadata(changed.as_bytes()).is_err());
        }

        let root = concat!(
            "/dev/oem/hd0   /\n    Blocks:   262140 total     87799 avail   [4096-byte blocks]\n",
            "    Files :     8192 total      7185 avail\n    Type  : qnx6\n",
            "    Flags : 00000001 [rdonly]\n    Option: sync=optional,ro\n",
        );
        let var = concat!(
            "/dev/ud/hd2   /var/\n    Blocks:     8188 total      4748 avail   [4096-byte blocks]\n",
            "    Files :     1024 total       937 avail\n    Type  : qnx6\n",
            "    Flags : 00000000 []\n    Option: sync=optional,sync=optional\n",
        );
        let stock_mount = root_mount(root.as_bytes()).unwrap();
        assert!(stock_mount.is_readonly());
        let writable_root = root.replace("00000001 [rdonly]", "00000020 [noatime]");
        let writable_mount = root_mount(writable_root.as_bytes()).unwrap();
        assert!(!writable_mount.is_readonly());
        for (observed_root, expected_readonly) in [(root, true), (&writable_root, false)] {
            let mut commands = Vec::new();
            let readonly = verify(|command, args| {
                assert_eq!(command, args[0]);
                let observed = *args.last().unwrap();
                commands.push(observed.to_owned());
                Ok(match (command, observed) {
                    ("/bin/ls", "/var") => listing.as_bytes().to_vec(),
                    ("/bin/df", "/var") => var.as_bytes().to_vec(),
                    ("/bin/df", _) => observed_root.as_bytes().to_vec(),
                    _ => panic!("unexpected OEM command"),
                })
            })
            .unwrap();
            assert_eq!(readonly, expected_readonly);
            assert_eq!(
                commands,
                [
                    "/var",
                    "/",
                    "/bin",
                    "/bin/df",
                    "/bin/ls",
                    "/scripts",
                    "/scripts/startup_cluster.sh",
                    "/var"
                ]
            );
        }
        var_mount(
            format!("{var}\n{writable_root}").as_bytes(),
            &writable_mount,
        )
        .unwrap();
        assert!(
            root_mount(
                root.replace("00000001 [rdonly]", "00000002 [noexec]")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(root_mount(format!("{root}\n{root}").as_bytes()).is_err());
        var_mount(var.as_bytes(), &stock_mount).unwrap();
        var_mount(format!("{var}\n{root}").as_bytes(), &stock_mount).unwrap();
        for changed in [
            var.replace("00000000 []", "00000001 [rdonly]"),
            var.replace("00000000 []", "00000002 [noexec]"),
            var.replace("/dev/ud/hd2", "/dev/oem/hd0"),
            var.replace("/var/", "/var/unsafe"),
            var.replace("qnx6", "ram"),
            format!("{var}\n{root}\n{root}"),
        ] {
            assert!(var_mount(changed.as_bytes(), &stock_mount).is_err());
        }
    }
}
