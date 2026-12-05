//! One product artifact-to-installed-authority mapping.

use std::path::Path;
#[cfg(any(target_os = "android", test))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use std::ffi::CString;
#[cfg(target_os = "android")]
use std::fs::File;
#[cfg(target_os = "android")]
use std::os::fd::FromRawFd;

use voboost_contract::release::{Artifact, ArtifactRole, Manifest};

use crate::{config, secure_fs::Directory, trust};

use voboost_shared::uninstall_contract;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstalledAuthority {
    RootFlat { mode: u32 },
    InstalledApk,
    ActiveGeneration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProductIdentity {
    pub(crate) release_identity: String,
    pub(crate) manifest_sha256: String,
}

pub(crate) fn load_identity() -> Result<ProductIdentity, String> {
    let manifest = load_manifest()?;
    Ok(ProductIdentity {
        release_identity: manifest.release_identity.clone(),
        manifest_sha256: manifest.digest()?,
    })
}

pub(crate) fn authority(artifact: &Artifact) -> InstalledAuthority {
    match artifact.role {
        ArtifactRole::App => InstalledAuthority::InstalledApk,
        ArtifactRole::QnxRuntime
        | ArtifactRole::QnxAgentModule
        | ArtifactRole::AgentCatalog
        | ArtifactRole::AgentCatalogSignature
        | ArtifactRole::AgentCommon
        | ArtifactRole::AgentModule
        | ArtifactRole::ResourceApk
        | ArtifactRole::ResourceLedger
        | ArtifactRole::QnxResourcePack
        | ArtifactRole::QnxResourceLedger => InstalledAuthority::ActiveGeneration,
        ArtifactRole::QnxDaemon
        | ArtifactRole::QnxInit
        | ArtifactRole::Daemon
        | ArtifactRole::Inject
        | ArtifactRole::Install
        | ArtifactRole::Restore
        | ArtifactRole::Uninstall
        | ArtifactRole::Selinux => InstalledAuthority::RootFlat { mode: 0o700 },
        ArtifactRole::Init => InstalledAuthority::RootFlat { mode: 0o644 },
        ArtifactRole::QnxImplant
        | ArtifactRole::RestoreAuthorization
        | ArtifactRole::RestoreSignature
        | ArtifactRole::Implant
        | ArtifactRole::Lsplant => InstalledAuthority::RootFlat { mode: 0o644 },
    }
}

pub(crate) fn load_manifest() -> Result<Manifest, String> {
    load_manifest_in(Path::new(config::ROOT_ZONE))
}

pub(crate) fn load_manifest_in(root_path: &Path) -> Result<Manifest, String> {
    let root =
        Directory::open(root_path).map_err(|error| format!("open active product root: {error}"))?;
    let bytes = root
        .read_trusted(
            voboost_contract::release::MANIFEST_NAME,
            voboost_contract::release::MAX_MANIFEST_BYTES,
            0o600,
        )
        .map_err(|error| format!("read active product manifest: {error}"))?;
    let signature = root
        .read_trusted(
            voboost_contract::release::MANIFEST_SIGNATURE_NAME,
            64,
            0o600,
        )
        .map_err(|error| format!("read active product signature: {error}"))?;
    voboost_contract::release::verify_manifest_signature(
        &bytes,
        &signature,
        &trust::release_catalog_public_key(),
    )
}

pub(crate) fn verify_runtime_for_abi(manifest: &Manifest, abi: &str) -> Result<(), String> {
    verify_runtime_for_abi_in(manifest, abi, Path::new(config::ROOT_ZONE))
}

fn verify_runtime_for_abi_in(manifest: &Manifest, abi: &str, root: &Path) -> Result<(), String> {
    let root =
        Directory::open(root).map_err(|error| format!("open installed product root: {error}"))?;
    let suffix = match abi {
        "arm64-v8a" => "arm64-v8a",
        "armeabi-v7a" => "armeabi-v7a",
        _ => return Err(format!("unsupported runtime ABI {abi}")),
    };
    verify_root_flat(
        &root,
        manifest.artifact(&format!("libimplant-{suffix}.so"))?,
    )?;
    Ok(())
}

pub(crate) fn verify_native_closure_until(
    manifest: &Manifest,
    deadline: Instant,
) -> Result<(), String> {
    check_deadline(deadline)?;
    let root = Directory::open(Path::new(config::ROOT_ZONE))
        .map_err(|error| format!("open installed product root: {error}"))?;
    for artifact in &manifest.artifacts {
        check_deadline(deadline)?;
        if matches!(authority(artifact), InstalledAuthority::RootFlat { .. }) {
            verify_root_flat_until(&root, artifact, deadline)?;
        }
    }
    check_deadline(deadline)
}

fn check_deadline(deadline: Instant) -> Result<(), String> {
    if Instant::now() >= deadline {
        Err("installed product observation deadline".into())
    } else {
        Ok(())
    }
}

pub(crate) fn verify_candidate_closure_in(
    manifest: &Manifest,
    require_active_manifest: bool,
    root_path: &Path,
) -> Result<(), String> {
    if require_active_manifest {
        let active = load_manifest_in(root_path)?;
        if active.digest()? != manifest.digest()?
            || active.release_identity != manifest.release_identity
        {
            return Err("active product manifest differs from candidate".into());
        }
    }
    let root = Directory::open(root_path)
        .map_err(|error| format!("open installed product root: {error}"))?;
    let generation = crate::generation::GenerationStore::new(
        root_path,
        root_path
            .join(crate::generation::GENERATIONS_DIR)
            .join(crate::generation::NEXT_DIR),
    )
    .active()
    .map_err(|error| error.to_string())?;
    for artifact in &manifest.artifacts {
        match authority(artifact) {
            InstalledAuthority::RootFlat { .. } => verify_root_flat(&root, artifact)?,
            InstalledAuthority::ActiveGeneration => {
                let installed = generation
                    .files
                    .iter()
                    .find(|file| file.file == artifact.file)
                    .ok_or_else(|| format!("active generation lacks {}", artifact.file))?;
                if installed.size != artifact.size || installed.sha256 != artifact.sha256 {
                    return Err(format!(
                        "active generation identity differs for {}",
                        artifact.file
                    ));
                }
                generation
                    .read_file_exact(&artifact.file)
                    .map_err(|error| error.to_string())?;
            }
            InstalledAuthority::InstalledApk => {
                verify_installed_apk_identity_in(artifact, root_path)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn installed_apk_matches_in(artifact: &Artifact, root_path: &Path) -> bool {
    verify_installed_apk_identity_in(artifact, root_path).is_ok()
}

fn verify_installed_apk_identity_in(artifact: &Artifact, root_path: &Path) -> Result<(), String> {
    verify_installed_apk_identity_until(
        artifact,
        root_path,
        Instant::now() + Duration::from_secs(15),
    )
    .map(|_| ())
}

pub(crate) fn verify_installed_apk_identity_until(
    artifact: &Artifact,
    root_path: &Path,
    deadline: Instant,
) -> Result<(String, std::fs::Metadata), String> {
    if Instant::now() >= deadline {
        return Err(apk_refused(
            "deadline",
            "installed APK observation deadline",
        ));
    }
    if artifact.role != ArtifactRole::App {
        return Err(apk_refused(
            "artifact",
            "installed APK observation requires the app artifact",
        ));
    }
    let expected_version = artifact
        .version_code
        .ok_or_else(|| apk_refused("artifact", "candidate APK versionCode is absent"))?;
    let expected_certificate = artifact
        .certificate_sha256
        .as_deref()
        .ok_or_else(|| apk_refused("artifact", "candidate APK certificate is absent"))?;
    #[cfg(target_os = "android")]
    {
        let _ = root_path;
        let path = crate::installed_apk::observe_installed_apk_until(
            artifact.size,
            &artifact.sha256,
            deadline,
        )
        .map_err(|error| apk_refused("pm-path", &error))?;
        let path_c = CString::new(path.as_str())
            .map_err(|_| apk_refused("pm-path", "installed APK path contains NUL"))?;
        let fd = unsafe {
            libc::open(
                path_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(apk_refused(
                "open",
                &format!(
                    "open installed APK signer authority: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let before = voboost_contract::apk::FileStamp::read(&file)
            .map_err(|error| apk_refused("signer", &error.to_string()))?;
        let signer = voboost_contract::apk::signer_sha256_v2_v3_until(&file, before, deadline)
            .map_err(|error| apk_refused("signer", &error.to_string()))?;
        let after = voboost_contract::apk::FileStamp::read(&file)
            .map_err(|error| apk_refused("signer", &error.to_string()))?;
        if before != after || hex::encode(signer) != expected_certificate {
            return Err(apk_refused(
                if before != after {
                    "file-changed"
                } else {
                    "signer"
                },
                "installed APK signer identity differs",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(apk_refused(
                "deadline",
                "installed APK observation deadline",
            ));
        }
        let query = Instant::now();
        let version = apk_version_queried(
            crate::fixed_process::output(
                "/system/bin/dumpsys",
                &["package", "ru.voboost"],
                remaining.min(Duration::from_secs(2)),
                1024 * 1024,
            ),
            query.elapsed(),
        )?;
        if version != expected_version {
            return Err(apk_refused("version", "installed APK versionCode differs"));
        }
        if crate::installed_apk::observe_installed_apk_until(
            artifact.size,
            &artifact.sha256,
            deadline,
        )
        .map_err(|error| apk_refused("pm-path", &error))?
            != path
        {
            return Err(apk_refused(
                "path-changed",
                "installed APK path changed while observing identity",
            ));
        }
        let metadata = file
            .metadata()
            .map_err(|error| apk_refused("signer", &error.to_string()))?;
        let final_stamp = voboost_contract::apk::FileStamp::read(&file)
            .map_err(|error| apk_refused("signer", &error.to_string()))?;
        let reopened =
            File::open(&path).map_err(|error| apk_refused("signer", &error.to_string()))?;
        if final_stamp != before
            || voboost_contract::apk::FileStamp::read(&reopened)
                .map_err(|error| apk_refused("signer", &error.to_string()))?
                != before
        {
            return Err(apk_refused(
                "file-changed",
                "installed APK file changed while observing identity",
            ));
        }
        return Ok((path, metadata));
    }
    #[cfg(not(target_os = "android"))]
    {
        let root = Directory::open(root_path).map_err(|error| error.to_string())?;
        root.verify_trusted_digest(
            "voboost-app.apk.host-observed",
            artifact.size,
            &artifact.sha256,
            0o600,
        )
        .map_err(|error| error.to_string())?;
        let bytes = root
            .read_trusted("voboost-app.apk.host-observed.json", 1024, 0o600)
            .map_err(|error| error.to_string())?;
        let observation: HostApkObservation = serde_json::from_slice(&bytes)
            .map_err(|error| format!("parse host APK observation: {error}"))?;
        let mut canonical = serde_json::to_vec(&observation).map_err(|error| error.to_string())?;
        canonical.push(b'\n');
        if canonical != bytes
            || observation.path != "/data/app/ru.voboost/base.apk"
            || observation.version_code != expected_version
            || observation.certificate_sha256 != expected_certificate
        {
            return Err("host APK observation differs".into());
        }
        let path = root_path.join("voboost-app.apk.host-observed");
        Ok((
            path.to_string_lossy().into_owned(),
            std::fs::metadata(path).map_err(|error| error.to_string())?,
        ))
    }
}

#[cfg(any(target_os = "android", test))]
use voboost_shared::installed_apk::parse_package_version_code;

#[cfg(any(target_os = "android", test))]
fn apk_version_from_query(
    result: Result<crate::fixed_process::BoundedOutput, String>,
) -> Result<u64, String> {
    let (reason, output, error) = match result {
        Ok(output) if !output.status.success() || !output.stderr.is_empty() => (
            "process-rejected",
            Some(output),
            "installed APK version query failed".into(),
        ),
        Ok(output) => match parse_package_version_code(&output.stdout) {
            Ok(version) => return Ok(version),
            Err(error) => ("invalid-version-output", Some(output), error),
        },
        Err(error) => {
            let reason = match error.as_str() {
                "/system/bin/dumpsys timed out" | "fixed process output timed out" => {
                    "runner-timeout"
                }
                "fixed process output exceeds its bound" => "runner-output-bound",
                _ => "runner-error",
            };
            (reason, None, error)
        }
    };
    use std::os::unix::process::ExitStatusExt;
    let stamp = crate::agent_state::boot_elapsed_ms();
    let number = |value: Option<i32>| value.map_or_else(|| "unavailable".into(), |n| n.to_string());
    let stream = |select: fn(&crate::fixed_process::BoundedOutput) -> &[u8]| {
        output.as_ref().map_or_else(
            || "unavailable".into(),
            |out| summarize_package_dump(select(out)),
        )
    };
    crate::log::producer(crate::canonical_log::ProducerRecord {
        level: crate::canonical_log::Level::Error,
        component: "installed-product".into(),
        message: "Installed APK version query failed".into(),
        fields: [
            ("reason".into(), reason.into()),
            // The canonical envelope also binds the boot; keep it for stderr fallback.
            (
                "bootId".into(),
                crate::operation_contract::current_boot_id()
                    .unwrap_or_else(|_| "unavailable".into()),
            ),
            (
                "bootElapsedMs".into(),
                stamp.map_or_else(|| "unavailable".into(), |ms| ms.to_string()),
            ),
            (
                "exitCode".into(),
                number(output.as_ref().and_then(|out| out.status.code())),
            ),
            (
                "signal".into(),
                number(output.as_ref().and_then(|out| out.status.signal())),
            ),
            ("stdout".into(), stream(|out| &out.stdout)),
            ("stderr".into(), stream(|out| &out.stderr)),
        ]
        .into(),
    });
    Err(error)
}

/// P13: the last recorded refusal of the installed APK observation and the end of
/// its one-second interval. The state spans every verification of this process.
static REFUSED_STAGE: Mutex<Option<((&'static str, String), Instant)>> = Mutex::new(None);

/// P13: a refusal keeps its error text for the caller and names the stage that
/// refused. A changed (stage, reason) is recorded; nothing is recorded within a
/// second of the last one. The log carries closed tokens only, because the error
/// text can quote the package manager's answer.
fn apk_refused(stage: &'static str, error: &str) -> String {
    let reason = refusal_reason(error);
    if let Ok(mut last) = REFUSED_STAGE.lock() {
        if stage_refused(&mut last, Instant::now(), stage, reason) {
            let stamp = crate::agent_state::boot_elapsed_ms();
            crate::log::producer(crate::canonical_log::ProducerRecord {
                level: crate::canonical_log::Level::Error,
                component: "installed-product".into(),
                message: "Installed APK observation refused".into(),
                fields: [
                    ("stage".into(), stage.into()),
                    ("reason".into(), reason.into()),
                    (
                        "errno".into(),
                        refusal_errno(error).map_or("none".into(), |errno| errno.to_string()),
                    ),
                    (
                        "bootId".into(),
                        crate::operation_contract::current_boot_id()
                            .unwrap_or_else(|_| "unavailable".into()),
                    ),
                    (
                        "bootElapsedMs".into(),
                        stamp.map_or_else(|| "unavailable".into(), |ms| ms.to_string()),
                    ),
                ]
                .into(),
            });
        }
    }
    error.to_string()
}

/// The closed reason of a refusal. The specific package manager markers come
/// first; the text itself never reaches the log.
fn refusal_reason(error: &str) -> &'static str {
    const KNOWN: [(&str, &str); 23] = [
        ("Can't find service: package", "package-service-unavailable"),
        (
            "Unable to get default service manager!",
            "service-manager-unavailable",
        ),
        ("installed application path query failed", "pm-query-failed"),
        ("path query deadline", "deadline"),
        ("verification deadline", "deadline"),
        ("observation deadline", "deadline"),
        ("requires the app artifact", "role"),
        ("versionCode is absent", "version-absent"),
        ("certificate is absent", "certificate-absent"),
        ("path contains NUL", "path-invalid"),
        ("is not UTF-8", "pm-output-invalid"),
        ("no exact base APK path", "pm-output-invalid"),
        ("lacks package prefix", "pm-output-invalid"),
        ("path is unsafe", "pm-path-unsafe"),
        ("expected exactly one installed base APK", "scan-candidates"),
        ("open installed base APK", "open-failed"),
        ("open installed APK signer authority", "open-failed"),
        ("identity differs from descriptor", "identity-differs"),
        ("signer identity differs", "signer-differs"),
        ("changed or differs from descriptor", "identity-changed"),
        ("versionCode differs", "version-differs"),
        ("path changed while observing identity", "path-changed"),
        ("file changed while observing identity", "file-changed"),
    ];
    KNOWN
        .iter()
        .find(|(needle, _)| error.contains(needle))
        .map_or("other", |(_, reason)| *reason)
}

/// The kernel errno an error text quotes, when it quotes one.
fn refusal_errno(error: &str) -> Option<i32> {
    error
        .split("(os error ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .and_then(|number| number.trim().parse().ok())
}

/// A refusal is a new fact only when it differs from the recorded one and the
/// interval since that record has passed.
fn stage_refused(
    last: &mut Option<((&'static str, String), Instant)>,
    now: Instant,
    stage: &'static str,
    reason: &str,
) -> bool {
    if last
        .as_ref()
        .is_some_and(|((known_stage, known_reason), until)| {
            (*known_stage == stage && known_reason == reason) || now < *until
        })
    {
        return false;
    }
    *last = Some(((stage, reason.to_string()), now + Duration::from_secs(1)));
    true
}

/// P14: the first successful version query of this process.
#[cfg(any(target_os = "android", test))]
static VERSION_OBSERVED: AtomicBool = AtomicBool::new(false);

/// The version query outcome; the first success of the process is one Info record.
#[cfg(any(target_os = "android", test))]
fn apk_version_queried(
    result: Result<crate::fixed_process::BoundedOutput, String>,
    duration: Duration,
) -> Result<u64, String> {
    let version = apk_version_from_query(result)?;
    record_version_observed(&VERSION_OBSERVED, duration);
    Ok(version)
}

#[cfg(any(target_os = "android", test))]
fn record_version_observed(observed: &AtomicBool, duration: Duration) {
    if observed.swap(true, Ordering::AcqRel) {
        return;
    }
    let stamp = crate::agent_state::boot_elapsed_ms();
    crate::log::producer(crate::canonical_log::ProducerRecord {
        level: crate::canonical_log::Level::Info,
        component: "installed-product".into(),
        message: "Installed APK version query succeeded".into(),
        fields: [
            (
                "bootId".into(),
                crate::operation_contract::current_boot_id()
                    .unwrap_or_else(|_| "unavailable".into()),
            ),
            (
                "bootElapsedMs".into(),
                stamp.map_or_else(|| "unavailable".into(), |ms| ms.to_string()),
            ),
            (
                "durationMs".into(),
                u64::try_from(duration.as_millis())
                    .unwrap_or(u64::MAX)
                    .to_string(),
            ),
        ]
        .into(),
    });
}

#[cfg(any(target_os = "android", test))]
fn summarize_package_dump(bytes: &[u8]) -> String {
    use std::collections::BTreeSet;

    // Package dumps can contain paths and other private metadata even on failure.
    // Report only fixed markers and byte counts, never a subprocess text fragment.
    let mut markers = BTreeSet::new();
    for line in bytes.split(|&byte| byte == b'\n').map(<[u8]>::trim_ascii) {
        let marker = match line {
            b"" => continue,
            b"Can't find service: package" => "Can't find service: package",
            b"Error dumping service info: (Permission denied) package" => {
                "package dump permission denied"
            }
            b"Error dumping service info: (Unknown error -32) package" => {
                "package dump binder status -32"
            }
            b"Unable to get default service manager!" => "Unable to get default service manager!",
            line if line.starts_with(b"*** SERVICE 'package' DUMP TIMEOUT (") => {
                "package dump timeout"
            }
            line if line.starts_with(b"Permission Denial:") => {
                "Permission Denial (details omitted)"
            }
            line if line.starts_with(b"Error dumping service info: (")
                && line.ends_with(b") package") =>
            {
                "package dump error (details omitted)"
            }
            line if line.starts_with(b"versionCode=") => "versionCode field present",
            _ => "unrecognized text omitted",
        };
        markers.insert(marker);
    }
    let mut summary = format!("{} bytes", bytes.len());
    for marker in markers {
        summary.push_str("; ");
        summary.push_str(marker);
    }
    summary
}

// The runtime observation reader exists only on host builds (Android verifies
// the installed APK through its own authority above); the struct stays
// available to the unified test module so host-observation fixtures compile
// for the android test target too.
#[cfg(any(not(target_os = "android"), test))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HostApkObservation {
    pub(crate) path: String,
    pub(crate) version_code: u64,
    pub(crate) certificate_sha256: String,
}

pub(crate) fn installed_package_authority_in(
    root_path: &Path,
) -> Result<uninstall_contract::PackageArtifact, String> {
    let root = Directory::open(root_path).map_err(|error| error.to_string())?;
    let uninstall = root
        .open_child("uninstall")
        .map_err(|error| error.to_string())?;
    let read = |name: &str, maximum| {
        uninstall
            .read_trusted(name, maximum, 0o600)
            .map_err(|error| error.to_string())
    };
    let inventory = voboost_shared::installed_state::read(&root, 64 * 1024)
        .map_err(|error| error.to_string())?;
    let artifacts = read("system-artifacts.json", 1024 * 1024)?;
    let baseline = read("current-baseline.json", 1024 * 1024)?;
    let policy = read("policy.meta.json", 1024 * 1024)?;
    let state = read("system-state.json", 1024 * 1024)?;
    let system = uninstall
        .open_child("system")
        .map_err(|error| error.to_string())?;
    let rc = system
        .read_trusted("voboost.rc", 1024 * 1024, 0o600)
        .map_err(|error| error.to_string())?;
    Ok(uninstall_contract::parse_committed_contract(
        &inventory, &artifacts, &baseline, &policy, &state, &rc,
    )?
    .artifacts
    .package)
}

fn verify_root_flat(root: &Directory, artifact: &Artifact) -> Result<(), String> {
    verify_root_flat_until(root, artifact, Instant::now() + Duration::from_secs(15))
}

fn verify_root_flat_until(
    root: &Directory,
    artifact: &Artifact,
    deadline: Instant,
) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    check_deadline(deadline)?;
    let InstalledAuthority::RootFlat { mode } = authority(artifact) else {
        return Err(format!("{} is not a root-flat artifact", artifact.file));
    };
    let mut file = root
        .open_trusted_file(&artifact.file, artifact.size, mode)
        .map_err(|error| format!("read installed {}: {error}", artifact.file))?;
    let stamp = |metadata: &std::fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    };
    let before = file.metadata().map_err(|error| error.to_string())?;
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        check_deadline(deadline)?;
        let read = file.read(&mut chunk).map_err(|error| error.to_string())?;
        check_deadline(deadline)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or("native artifact size overflow")?;
        if total > artifact.size {
            return Err("native artifact exceeds declared size".into());
        }
        digest.update(&chunk[..read]);
    }
    if stamp(&before) != stamp(&file.metadata().map_err(|error| error.to_string())?)
        || total != artifact.size
        || hex::encode(digest.finalize()) != artifact.sha256
    {
        return Err(format!("installed {} identity differs", artifact.file));
    }
    check_deadline(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_closure_rejects_an_expired_deadline_before_opening_payloads() {
        let manifest = Manifest::parse(include_bytes!(
            "../../test/fixtures/product-release/voboost/valid/minimal.json"
        ))
        .unwrap();
        assert_eq!(
            verify_native_closure_until(&manifest, Instant::now()).unwrap_err(),
            "installed product observation deadline"
        );
    }
    use sha2::{Digest, Sha256};
    use std::fs::{self, hard_link};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use voboost_contract::release::{Abi, Activation, ArtifactRole};

    fn artifact(file: &str) -> Artifact {
        let (role, activation, abi) = voboost_contract::release::classify(file).unwrap();
        Artifact {
            role,
            file: file.to_string(),
            size: 1,
            sha256: "a".repeat(64),
            activation,
            package_name: (role == ArtifactRole::App).then(|| "ru.voboost".to_string()),
            version_code: (role == ArtifactRole::App).then_some(1),
            certificate_sha256: (role == ArtifactRole::App).then(|| "b".repeat(64)),
            abi,
            resource: None,
        }
    }

    #[test]
    fn every_product_role_has_one_flat_apk_or_generation_authority() {
        for (file, expected) in [
            ("voboost-app.apk", InstalledAuthority::InstalledApk),
            (
                "voboost-daemon",
                InstalledAuthority::RootFlat { mode: 0o700 },
            ),
            (
                "voboost-inject",
                InstalledAuthority::RootFlat { mode: 0o700 },
            ),
            ("voboost.rc", InstalledAuthority::RootFlat { mode: 0o644 }),
            ("restore.json", InstalledAuthority::RootFlat { mode: 0o644 }),
            (
                "libimplant-arm64-v8a.so",
                InstalledAuthority::RootFlat { mode: 0o644 },
            ),
            ("agents.json", InstalledAuthority::ActiveGeneration),
            ("agent-common.dex", InstalledAuthority::ActiveGeneration),
            ("agent-settings.dex", InstalledAuthority::ActiveGeneration),
            (
                "resource-i18n-ru-setting-a9.apk",
                InstalledAuthority::ActiveGeneration,
            ),
            (
                "resource-i18n-ru-setting-a9.json",
                InstalledAuthority::ActiveGeneration,
            ),
        ] {
            assert_eq!(authority(&artifact(file)), expected, "{file}");
        }
    }

    #[test]
    fn active_product_loader_rejects_sparse_oversize_and_links_before_parse() {
        use std::fs::OpenOptions;

        let directory = tempfile::tempdir().unwrap();
        let manifest = directory
            .path()
            .join(voboost_contract::release::MANIFEST_NAME);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&manifest)
            .unwrap();
        file.set_len(voboost_contract::release::MAX_MANIFEST_BYTES as u64 + 1)
            .unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            directory
                .path()
                .join(voboost_contract::release::MANIFEST_SIGNATURE_NAME),
            [0u8; 64],
        )
        .unwrap();
        fs::set_permissions(
            directory
                .path()
                .join(voboost_contract::release::MANIFEST_SIGNATURE_NAME),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(load_manifest_in(directory.path()).is_err());

        fs::remove_file(&manifest).unwrap();
        let victim = directory.path().join("victim");
        fs::write(&victim, b"{}").unwrap();
        symlink(&victim, &manifest).unwrap();
        assert!(load_manifest_in(directory.path()).is_err());
    }

    #[test]
    fn apk_version_query_failure_logs_bounded_separate_streams_without_private_text() {
        use crate::canonical_log::{with_test_log, CanonicalLog, Level, Query};
        use crate::fixed_process::BoundedOutput;
        use std::os::unix::process::ExitStatusExt;

        let directory = tempfile::tempdir().unwrap();
        let logs = directory.path().join("logs");
        let boot_before = crate::agent_state::boot_elapsed_ms().unwrap();
        with_test_log(&logs, || {
            let query = |status, stdout: Vec<u8>, stderr: &[u8]| {
                apk_version_from_query(Ok(BoundedOutput {
                    status: std::process::ExitStatus::from_raw(status),
                    stdout,
                    stderr: stderr.to_vec(),
                }))
            };
            let mut stdout = b"codePath=/data/app/PRIVATE_PATH\nversionCode=42\n".to_vec();
            stdout.resize(1024 * 1024, 0xff);
            assert_eq!(
                query(
                    0,
                    stdout,
                    b"Can't find service: package\npassword=PRIVATE_PASSWORD\r\n\x1b"
                )
                .unwrap_err(),
                "installed APK version query failed"
            );
            assert_eq!(
                query(libc::SIGTERM, Vec::new(), b"").unwrap_err(),
                "installed APK version query failed"
            );
            assert_eq!(
                query(
                    0,
                    b"Permission Denial: uid=10000 arbitrary-private-text\n".to_vec(),
                    b""
                )
                .unwrap_err(),
                "package dump has no unique versionCode"
            );
            assert_eq!(
                apk_version_from_query(Err("/system/bin/dumpsys timed out".into())).unwrap_err(),
                "/system/bin/dumpsys timed out"
            );
            assert_eq!(query(0, b"versionCode=42\n".to_vec(), b"").unwrap(), 42);
        });
        let records = CanonicalLog::open_for_export(logs)
            .unwrap()
            .query(&Query {
                after_sequence: 0,
                limit: 10,
                levels: vec![Level::Error],
                kinds: vec![],
                agent_ids: vec![],
                search: None,
                from_epoch_millis: 0,
                to_epoch_millis: u64::MAX,
            })
            .unwrap()
            .records;
        let [missing, signaled, permission, timeout] = records.as_slice() else {
            panic!(
                "expected exactly four failure records, got {}",
                records.len()
            );
        };
        let boot_after = crate::agent_state::boot_elapsed_ms().unwrap();
        let boot_id =
            crate::operation_contract::current_boot_id().unwrap_or_else(|_| "unavailable".into());
        for record in &records {
            assert_eq!(record.component, "installed-product");
            assert_eq!(record.fields["bootId"], boot_id);
            let ms = record.fields["bootElapsedMs"].parse::<u64>().unwrap();
            assert!((boot_before..=boot_after).contains(&ms));
            let serialized = serde_json::to_string(record).unwrap();
            assert!(serialized.len() < 1024);
            for private in [
                "PRIVATE_PATH",
                "PRIVATE_PASSWORD",
                "arbitrary-private-text",
                "uid=10000",
                "\\u001b",
            ] {
                assert!(!serialized.contains(private));
            }
        }
        assert_eq!(missing.fields["exitCode"], "0");
        assert_eq!(
            missing.fields["stdout"],
            "1048576 bytes; unrecognized text omitted; versionCode field present"
        );
        assert!(missing.fields["stderr"].contains("Can't find service: package"));
        assert_eq!(signaled.fields["signal"], libc::SIGTERM.to_string());
        assert_eq!(signaled.fields["exitCode"], "unavailable");
        assert_eq!(permission.fields["reason"], "invalid-version-output");
        assert!(permission.fields["stdout"].contains("Permission Denial (details omitted)"));
        assert_eq!(permission.fields["stderr"], "0 bytes");
        assert_eq!(timeout.fields["reason"], "runner-timeout");
        assert_eq!(timeout.fields["stdout"], "unavailable");
        assert_eq!(timeout.fields["stderr"], "unavailable");
    }

    #[test]
    fn refusal_reasons_are_closed_tokens_with_the_quoted_errno() {
        // P13: every error text of the observation maps to one token; the package
        // manager's answer is classified by its fixed markers and never copied.
        for (error, reason) in [
            ("installed APK observation requires the app artifact", "role"),
            ("installed APK observation deadline", "deadline"),
            ("installed base APK verification deadline", "deadline"),
            (
                "installed base APK path unavailable: pm probe: installed application path query failed: exit=1 detail=Can't find service: package; scan: open /data/app: Permission denied (os error 13)",
                "package-service-unavailable",
            ),
            (
                "installed base APK path unavailable: pm probe: installed application path query failed: exit=1 detail=Unable to get default service manager!; scan: open /data/app: Permission denied (os error 13)",
                "service-manager-unavailable",
            ),
            (
                "installed base APK path unavailable: pm probe: installed application path query failed: exit=1 detail=/data/app/ru.voboost-1/base.apk; scan: expected exactly one installed base APK, found 0",
                "pm-query-failed",
            ),
            (
                "installed base APK path unavailable: pm probe: installed APK path is not UTF-8; scan: expected exactly one installed base APK, found 2",
                "pm-output-invalid",
            ),
            ("open installed base APK: Permission denied (os error 13)", "open-failed"),
            (
                "open installed APK signer authority: No such file or directory (os error 2)",
                "open-failed",
            ),
            ("installed base APK identity differs from descriptor", "identity-differs"),
            ("installed APK signer identity differs", "signer-differs"),
            (
                "installed base APK changed or differs from descriptor",
                "identity-changed",
            ),
            ("installed APK versionCode differs", "version-differs"),
            (
                "installed APK path changed while observing identity",
                "path-changed",
            ),
            (
                "installed APK file changed while observing identity",
                "file-changed",
            ),
            ("candidate APK versionCode is absent", "version-absent"),
            ("candidate APK certificate is absent", "certificate-absent"),
            ("installed APK path contains NUL", "path-invalid"),
            ("installed application has no exact base APK path", "pm-output-invalid"),
            ("installed APK path lacks package prefix", "pm-output-invalid"),
            ("installed base APK path is unsafe", "pm-path-unsafe"),
            ("something no fixture anticipated", "other"),
        ] {
            assert_eq!(refusal_reason(error), reason, "{error}");
        }
        assert_eq!(
            refusal_errno("open installed base APK: Permission denied (os error 13)"),
            Some(13)
        );
        assert_eq!(refusal_errno("installed APK versionCode differs"), None);
        assert_eq!(refusal_errno("failed (os error not-a-number)"), None);
    }

    #[test]
    fn a_refusal_stream_is_one_record_per_changed_stage_and_second() {
        // P13: two refusals alternating every millisecond across a hundred seconds
        // stay at one record per second; a known refusal is never repeated.
        let start = Instant::now();
        let mut last = None;
        let mut recorded = 0;
        for index in 0..100_000_u32 {
            let stage = if index % 2 == 0 { "pm-path" } else { "signer" };
            if stage_refused(
                &mut last,
                start + Duration::from_millis(u64::from(index)),
                stage,
                "refused",
            ) {
                recorded += 1;
            }
        }
        assert_eq!(recorded, 100);
        let late = start + Duration::from_secs(3600);
        // The last recorded refusal was at the signer stage; the other stage is new.
        assert!(stage_refused(&mut last, late, "pm-path", "refused"));
        assert!(!stage_refused(
            &mut last,
            late + Duration::from_secs(2),
            "pm-path",
            "refused"
        ));
        assert!(!stage_refused(
            &mut last,
            late + Duration::from_millis(500),
            "open",
            "refused"
        ));
        assert!(stage_refused(
            &mut last,
            late + Duration::from_secs(1),
            "open",
            "refused"
        ));
        // A new reason at a known stage is a new fact once the interval has passed.
        assert!(!stage_refused(
            &mut last,
            late + Duration::from_millis(1500),
            "open",
            "other"
        ));
        assert!(stage_refused(
            &mut last,
            late + Duration::from_secs(9),
            "open",
            "other"
        ));
    }

    #[test]
    fn apk_refusal_and_first_success_records_carry_stage_and_boot_time() {
        use crate::canonical_log::{with_test_log, CanonicalLog, Level, Query};
        use std::os::unix::process::ExitStatusExt;
        let directory = tempfile::tempdir().unwrap();
        let logs = directory.path().join("logs");
        let boot_before = crate::agent_state::boot_elapsed_ms().unwrap();
        with_test_log(&logs, || {
            // Other tests may record into this process-wide cadence meanwhile; they
            // can only suppress a record here, never add one to this log. The text
            // quotes the package manager's answer; the log keeps a closed token.
            let quoted = "installed base APK path unavailable: pm probe: installed application path query failed: exit=1 detail=package:/data/app/ru.voboost-PRIVATE/base.apk; scan: expected exactly one installed base APK, found 0";
            for _ in 0..1000 {
                assert_eq!(apk_refused("pm-path", quoted), quoted);
            }
            let query = || crate::fixed_process::BoundedOutput {
                status: std::process::ExitStatus::from_raw(0),
                stdout: b"versionCode=42\n".to_vec(),
                stderr: Vec::new(),
            };
            assert_eq!(
                apk_version_queried(Ok(query()), Duration::from_millis(7)).unwrap(),
                42
            );
            assert_eq!(
                apk_version_queried(Ok(query()), Duration::from_millis(7)).unwrap(),
                42
            );
            // A local flag proves the once-per-process rule by itself.
            let flag = AtomicBool::new(false);
            record_version_observed(&flag, Duration::from_millis(5));
            record_version_observed(&flag, Duration::from_millis(5));
        });
        let boot_after = crate::agent_state::boot_elapsed_ms().unwrap();
        let records = CanonicalLog::open_for_export(&logs)
            .unwrap()
            .query(&Query {
                after_sequence: 0,
                limit: 100,
                levels: vec![Level::Error, Level::Info],
                kinds: vec![],
                agent_ids: vec![],
                search: None,
                from_epoch_millis: 0,
                to_epoch_millis: u64::MAX,
            })
            .unwrap()
            .records;
        let boot_id =
            crate::operation_contract::current_boot_id().unwrap_or_else(|_| "unavailable".into());
        for record in &records {
            assert_eq!(record.component, "installed-product");
            assert_eq!(record.fields["bootId"], boot_id);
            let ms = record.fields["bootElapsedMs"].parse::<u64>().unwrap();
            assert!((boot_before..=boot_after).contains(&ms));
        }
        let refused: Vec<_> = records
            .iter()
            .filter(|record| record.message == "Installed APK observation refused")
            .collect();
        assert!(refused.len() <= 1);
        if let [record] = refused.as_slice() {
            assert_eq!(record.level, Level::Error);
            assert_eq!(record.fields["stage"], "pm-path");
            assert_eq!(record.fields["reason"], "pm-query-failed");
            assert_eq!(record.fields["errno"], "none");
            assert!(!serde_json::to_string(record).unwrap().contains("PRIVATE"));
        }
        let succeeded: Vec<_> = records
            .iter()
            .filter(|record| record.message == "Installed APK version query succeeded")
            .collect();
        // The global first success may belong to another test; the local flag is exact.
        assert!((1..=2).contains(&succeeded.len()));
        assert!(succeeded.iter().all(|record| record.level == Level::Info));
        assert_eq!(
            succeeded
                .iter()
                .filter(|record| record.fields["durationMs"] == "5")
                .count(),
            1
        );
    }

    #[test]
    fn package_dump_version_code_is_unique_positive_and_exact() {
        assert_eq!(
            parse_package_version_code(b"Packages:\n  versionCode=42 minSdk=28\n").unwrap(),
            42
        );
        for hostile in [
            b"versionCode=0\n".as_slice(),
            b"versionCode=-1\n".as_slice(),
            b"versionCode=1x\n".as_slice(),
            b"versionCode=1\nversionCode=2\n".as_slice(),
            b"no version\n".as_slice(),
            b"versionCode=1\xff\n".as_slice(),
        ] {
            assert!(parse_package_version_code(hostile).is_err());
        }
    }

    #[test]
    fn runtime_uses_exact_flat_abi_qualified_basenames() {
        let manifest = Manifest::parse(include_bytes!(
            "../../test/fixtures/product-release/voboost/valid/minimal.json"
        ))
        .unwrap();
        for abi in [Abi::Arm64V8a, Abi::ArmeabiV7a] {
            let suffix = match abi {
                Abi::Arm64V8a => "arm64-v8a",
                Abi::ArmeabiV7a => "armeabi-v7a",
                Abi::QnxAarch64 => panic!("Android runtime fixture cannot select QNX"),
            };
            let item = manifest
                .artifact(&format!("libimplant-{suffix}.so"))
                .unwrap();
            assert_eq!(item.activation, Activation::NativeRuntime);
            assert_eq!(item.abi, Some(abi));
            assert_eq!(
                authority(item),
                InstalledAuthority::RootFlat { mode: 0o644 }
            );
        }
        assert!(manifest
            .artifact("payload/arm64-v8a/libimplant.so")
            .is_err());
    }

    #[test]
    fn runtime_rejects_missing_mode_hash_symlink_hardlink_and_abi_substitution() {
        let mut manifest = Manifest::parse(include_bytes!(
            "../../test/fixtures/product-release/voboost/valid/minimal.json"
        ))
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let implant = b"arm64-implant";
        {
            let (name, bytes) = ("libimplant-arm64-v8a.so", implant.as_slice());
            let artifact = manifest
                .artifacts
                .iter_mut()
                .find(|v| v.file == name)
                .unwrap();
            artifact.size = bytes.len() as u64;
            artifact.sha256 = hex::encode(Sha256::digest(bytes));
            fs::write(root.path().join(name), bytes).unwrap();
            fs::set_permissions(root.path().join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_ok());

        let implant_path = root.path().join("libimplant-arm64-v8a.so");
        fs::set_permissions(&implant_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_err());
        fs::set_permissions(&implant_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&implant_path, b"wrong-identity").unwrap();
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_err());
        fs::remove_file(&implant_path).unwrap();
        let unrelated = root.path().join("unrelated.so");
        fs::write(&unrelated, implant).unwrap();
        fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o644)).unwrap();
        symlink("unrelated.so", &implant_path).unwrap();
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_err());
        fs::remove_file(&implant_path).unwrap();
        hard_link(&unrelated, &implant_path).unwrap();
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_err());
        fs::remove_file(&implant_path).unwrap();
        assert!(verify_runtime_for_abi_in(&manifest, "arm64-v8a", root.path()).is_err());
        assert!(verify_runtime_for_abi_in(&manifest, "arm64", root.path()).is_err());
    }

    #[test]
    fn runtime_and_active_status_use_product_authority_not_component_manifest() {
        let runtime = include_str!("runtime.rs");
        assert!(runtime.contains("installed_product::load_manifest()"));
        assert!(runtime.contains("installed_product::verify_runtime_for_abi"));
        assert!(!runtime.contains("ReleaseManifest::load()"));
        assert!(!runtime.contains("verify_payload_for_abi"));

        let transport = include_str!("ota_transport.rs");
        let active = transport
            .split("fn load_active_release()")
            .nth(1)
            .unwrap()
            .split("fn invalid(")
            .next()
            .unwrap();
        assert!(active.contains("installed_product::load_manifest()"));
        assert!(active.contains("installed_product::verify_native_closure"));
        assert!(!active.contains("voboost-inject.json"));
    }
}
