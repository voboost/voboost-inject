//! Read-only OEM settings snapshots. No provider startup, schema migration or file creation.
use super::clock::Stamp;
use super::probe::Cadence;
use super::Event;
use crate::native_api::Read;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// P6: at most this many OEM settings records leave one owner process.
const SETTINGS_RECORDS: usize = 40;
/// P4: a changed scan refusal is never recorded sooner than this.
const SCAN_FAILURE_INTERVAL: Duration = Duration::from_secs(5);
/// P6: a changed settings observation is never recorded sooner than this.
const SETTINGS_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    identity: String,
    fields: BTreeMap<String, u8>,
    service_running: bool,
    input_error: Option<(String, bool)>,
}

/// One bootstrap-trigger scan of `/proc` for the OEM CAN service process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServiceScan {
    /// No OEM CAN service process; bootstrap defaults remain valid.
    Absent,
    /// The OEM CAN service process with this pid exists.
    Present { pid: u32 },
}

/// A refused service scan: the stage that refused and its error.
#[derive(Debug)]
pub(super) struct ScanFailure {
    pub(super) stage: &'static str,
    pub(super) error: io::Error,
}

/// P6: what one OEM settings observation established, without any OEM text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettingsFacts {
    /// `persist.sys.qg.userid` is set; its value never leaves the snapshot identity.
    pub(super) user_id_set: bool,
    /// `persist.sys.qg.multiuser` as `empty`, `0`, `1` or `other`.
    pub(super) multiuser: &'static str,
    /// `guest`, `user`, `denied`, `invalid` or `unknown`; never the account text.
    pub(super) account: &'static str,
    /// The examined database branches and the state of each, comma-separated in the same order.
    pub(super) db_branch: String,
    pub(super) db_state: String,
    pub(super) daily_repeat: Setting,
    pub(super) account_info: Setting,
    pub(super) eps_mode_set: Setting,
    pub(super) prop_mode_set: Setting,
    /// The derived controller inputs are complete and not invalidated.
    pub(super) fields_ready: bool,
}

impl Default for SettingsFacts {
    fn default() -> Self {
        Self {
            user_id_set: false,
            multiuser: "unknown",
            account: "unknown",
            db_branch: "none".into(),
            db_state: "unknown".into(),
            daily_repeat: Setting::Unknown,
            account_info: Setting::Unknown,
            eps_mode_set: Setting::Unknown,
            prop_mode_set: Setting::Unknown,
            fields_ready: false,
        }
    }
}

/// One integer OEM setting as the snapshot would read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Setting {
    /// The database was not read.
    Unknown,
    Absent,
    Invalid,
    Value(i32),
}

impl fmt::Display for Setting {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => out.write_str("unknown"),
            Self::Absent => out.write_str("absent"),
            Self::Invalid => out.write_str("invalid"),
            Self::Value(value) => write!(out, "{value}"),
        }
    }
}

enum Observation {
    Scan {
        result: Result<ServiceScan, ScanFailure>,
        scan_ms: u64,
        scans: u64,
    },
    Powertrain(Result<Option<&'static str>, String>),
    Snapshot(Stamp, io::Result<Snapshot>, SettingsFacts),
}

pub(super) struct Inputs {
    result: mpsc::Receiver<Observation>,
    request: mpsc::SyncSender<(bool, bool)>,
    snapshot: Option<Snapshot>,
    observed: Stamp,
    next: Instant,
    pending: bool,
    probe_powertrain: bool,
    bootstrap: bool,
    powertrain_error: Option<String>,
    error: Option<(String, bool)>,
    service_seen: bool,
    powertrain: Option<Option<&'static str>>,
    pub(super) fence: Arc<AtomicU64>,
    scan_failures: Cadence<(&'static str, Option<i32>)>,
    settings: Cadence<SettingsFacts>,
    scans: u64,
}

impl Inputs {
    pub(super) fn start() -> io::Result<Self> {
        let (request, requests) = mpsc::sync_channel(1);
        let (results, result) = mpsc::sync_channel(3);
        std::thread::Builder::new()
            .name("voboost-inputs".into())
            .spawn(move || {
                let mut powertrain = None;
                let mut retry = Instant::now();
                let mut scans = 0u64;
                while let Ok((probe, bootstrap)) = requests.recv() {
                    if bootstrap {
                        scans = scans.saturating_add(1);
                        let started = Instant::now();
                        let result = bootstrap_ready();
                        // A refused scan changes no state here (P4 reports it); the
                        // snapshot observation below decides as it always did.
                        let scan = Observation::Scan {
                            result,
                            scan_ms: elapsed_ms(started),
                            scans,
                        };
                        if results.send(scan).is_err() {
                            break;
                        }
                    }
                    if probe && powertrain.is_none() && Instant::now() >= retry {
                        let profile_result = voboost_shared::vehicle_profile::cached_powertrain(
                            Path::new(crate::config::ROOT_ZONE),
                        )
                        .map_err(|error| format!("{error:#}"));
                        if let Ok(Some(value)) = profile_result.as_ref() {
                            powertrain = Some(*value);
                        }
                        retry = Instant::now() + Duration::from_secs(1);
                        if results
                            .send(Observation::Powertrain(profile_result))
                            .is_err()
                        {
                            break;
                        }
                    }
                    let (snapshot, facts) = if bootstrap {
                        observe()
                    } else {
                        (
                            Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "bootstrap transport completed",
                            )),
                            SettingsFacts::default(),
                        )
                    };
                    if results
                        .send(Observation::Snapshot(Stamp::now(), snapshot, facts))
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            result,
            request,
            snapshot: None,
            observed: Stamp::now(),
            next: Instant::now(),
            pending: false,
            probe_powertrain: false,
            bootstrap: true,
            powertrain_error: None,
            error: None,
            service_seen: false,
            powertrain: None,
            fence: Arc::new(AtomicU64::new(0)),
            scan_failures: Cadence::default(),
            settings: Cadence::default(),
            scans: 0,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(fields: BTreeMap<String, u8>) -> Self {
        let (_results, result) = mpsc::sync_channel(1);
        let (request, _requests) = mpsc::sync_channel(1);
        Self {
            result,
            request,
            snapshot: Some(Snapshot {
                identity: "fixture".into(),
                fields,
                service_running: false,
                input_error: None,
            }),
            observed: Stamp::now(),
            next: Instant::now(),
            pending: false,
            probe_powertrain: false,
            bootstrap: true,
            powertrain_error: None,
            error: None,
            service_seen: false,
            powertrain: None,
            fence: Arc::new(AtomicU64::new(1)),
            scan_failures: Cadence::default(),
            settings: Cadence::default(),
            scans: 0,
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.snapshot = None;
        self.fence.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn poll(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        for _ in 0..3 {
            let Ok(observation) = self.result.try_recv() else {
                break;
            };
            match observation {
                Observation::Scan {
                    result,
                    scan_ms,
                    scans,
                } => {
                    self.scans = scans;
                    match result {
                        Ok(ServiceScan::Present { pid }) => {
                            // P5: the first sight of the service process is one fact.
                            if !self.service_seen {
                                events.push(Event::ServiceSeen {
                                    pid: Some(pid),
                                    scan_ms: Some(scan_ms),
                                    scans,
                                });
                            }
                            self.service_seen = true;
                        }
                        Ok(ServiceScan::Absent) => {}
                        Err(failure) => {
                            let errno = failure.error.raw_os_error();
                            if self.scan_failures.on_change(
                                Instant::now(),
                                (failure.stage, errno),
                                SCAN_FAILURE_INTERVAL,
                                usize::MAX,
                            ) {
                                events.push(Event::ScanFailed {
                                    stage: failure.stage,
                                    errno,
                                    scans,
                                });
                            }
                        }
                    }
                }
                Observation::Powertrain(result) => self.observe_powertrain(result),
                Observation::Snapshot(captured_at, result, facts) => {
                    self.pending = false;
                    let available = result.is_ok();
                    let observed = !matches!(
                        result.as_ref(),
                        Err(error) if error.kind() == io::ErrorKind::Unsupported
                    );
                    self.error = if self.bootstrap {
                        match result.as_ref() {
                            Ok(snapshot) => snapshot.input_error.clone(),
                            Err(error) if error.kind() != io::ErrorKind::Unsupported => {
                                Some((error.to_string(), transient(error)))
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    let snapshot = result.ok();
                    let running = snapshot
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.service_running);
                    if running && !self.service_seen {
                        // The snapshot found the service where no scan reported its pid.
                        events.push(Event::ServiceSeen {
                            pid: None,
                            scan_ms: None,
                            scans: self.scans,
                        });
                    }
                    self.service_seen |= running;
                    if self.snapshot != snapshot {
                        self.fence.fetch_add(1, Ordering::AcqRel);
                    }
                    self.snapshot = snapshot;
                    self.observed = captured_at;
                    // P6: only a changed observation, spaced, bounded per process.
                    if observed
                        && self.settings.on_change(
                            Instant::now(),
                            facts.clone(),
                            SETTINGS_INTERVAL,
                            SETTINGS_RECORDS,
                        )
                    {
                        events.push(Event::SettingsObserved {
                            facts,
                            sampled_boot_ms: captured_at.boot_ms,
                        });
                    }
                    // Readiness is retried outside the owner poll, with a bounded scan rate.
                    self.next = self.observed.at
                        + if available {
                            Duration::from_millis(100)
                        } else if self.error.as_ref().is_some_and(|(_, expected)| *expected) {
                            Duration::from_millis(250)
                        } else {
                            Duration::from_secs(1)
                        };
                }
            }
        }
        if Instant::now() >= self.next && !self.pending && (self.bootstrap || self.probe_powertrain)
        {
            self.pending = self
                .request
                .try_send((self.probe_powertrain, self.bootstrap))
                .is_ok();
        }
        if !self.observed.fresh(Duration::from_secs(1)) && self.snapshot.take().is_some() {
            self.fence.fetch_add(1, Ordering::AcqRel);
        }
        events
    }

    fn observe_powertrain(&mut self, result: Result<Option<&'static str>, String>) {
        match result {
            Ok(value) => {
                self.powertrain_error = None;
                if self.powertrain != Some(value) {
                    self.fence.fetch_add(1, Ordering::AcqRel);
                }
                self.powertrain = Some(value);
            }
            Err(error) => {
                self.powertrain_error = Some(error);
            }
        }
    }

    pub(super) fn finish_bootstrap(&mut self) {
        if self.bootstrap {
            self.bootstrap = false;
            self.error = None;
            self.invalidate();
        }
    }
    pub(super) fn error(&self) -> Option<&(String, bool)> {
        self.error.as_ref()
    }

    pub(super) fn powertrain_error(&self) -> Option<&str> {
        self.powertrain_error.as_deref()
    }

    pub(super) fn service_seen(&self) -> bool {
        self.service_seen
    }

    pub(super) fn require_powertrain(&mut self, required: bool) {
        self.probe_powertrain = required;
    }

    pub(super) fn powertrain(&self) -> Option<Option<&'static str>> {
        self.powertrain
    }

    pub(super) fn observed(&self) -> Stamp {
        self.observed
    }

    pub(super) fn read(&self, fields: &[&str]) -> Read<Vec<u8>> {
        if self.service_seen || !self.observed.fresh(Duration::from_secs(1)) {
            return Read::Unavailable;
        }
        self.snapshot
            .as_ref()
            .and_then(|snapshot| {
                fields
                    .iter()
                    .map(|field| snapshot.fields.get(*field).copied())
                    .collect()
            })
            .map_or(Read::Unavailable, Read::Value)
    }
}

pub(super) fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
    ) || matches!(error.raw_os_error(), Some(libc::ENODEV | libc::EAGAIN))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "OEM settings snapshot unavailable",
    )
}

#[cfg(target_os = "android")]
pub(super) fn property(name: &str) -> io::Result<String> {
    unsafe extern "C" {
        fn __system_property_get(
            name: *const libc::c_char,
            value: *mut libc::c_char,
        ) -> libc::c_int;
    }
    let name = CString::new(name).map_err(|_| invalid())?;
    let mut value = [0 as libc::c_char; 92];
    let count = unsafe { __system_property_get(name.as_ptr(), value.as_mut_ptr()) };
    if !(0..92).contains(&count) {
        return Err(invalid());
    }
    unsafe { CStr::from_ptr(value.as_ptr()) }
        .to_str()
        .map(String::from)
        .map_err(|_| invalid())
}

#[cfg(not(target_os = "android"))]
pub(super) fn property(_: &str) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OEM properties require Android",
    ))
}

fn input_stage<T>(stage: &str, observed: io::Result<T>) -> io::Result<T> {
    observed.map_err(|error| stage_error(stage, error))
}

/// Only a permission denial carries its stage in the text.
fn stage_error(stage: &str, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(error.kind(), format!("{stage}: {error}"))
    } else {
        error
    }
}

/// One observation and the PII-free facts it established on the way (P6).
fn observe() -> (io::Result<Snapshot>, SettingsFacts) {
    let mut facts = SettingsFacts::default();
    let result = observe_snapshot(&mut facts);
    (result, facts)
}

fn observe_snapshot(facts: &mut SettingsFacts) -> io::Result<Snapshot> {
    let user = input_stage("OEM user property", property("persist.sys.qg.userid"))?;
    facts.user_id_set = !user.is_empty();
    let multi = input_stage(
        "OEM multiuser property",
        property("persist.sys.qg.multiuser"),
    )?;
    facts.multiuser = match multi.as_str() {
        "" => "empty",
        "0" => "0",
        "1" => "1",
        _ => "other",
    };
    let account_path = Path::new("/private/configs/token/accountInfo");
    let account = bounded_account(account_path);
    facts.account = account_state(&account);
    let mut service_running = !input_stage(
        "OEM CAN service observation",
        service_absent(bootstrap_ready()),
    )?;
    let path = input_stage(
        "OEM settings database lookup",
        resolve_observed(&user, &multi, facts),
    )?;
    facts.db_state = "found".into();
    let before = input_stage("OEM settings database identity", database_identity(&path))
        .inspect_err(|error| facts.database_refused(error))?;
    let rows = input_stage("OEM settings database read", read(&path))
        .inspect_err(|error| facts.database_refused(error))?;
    facts.settings(&rows);
    ensure_database_identity(&path, before).inspect_err(|_| facts.db_state = "invalid".into())?;
    service_running |= !input_stage(
        "OEM CAN service observation",
        service_absent(bootstrap_ready()),
    )?;
    if property("persist.sys.qg.userid")? != user
        || property("persist.sys.qg.multiuser")? != multi
        || resolve(&user, &multi)? != path
    {
        return Err(invalid());
    }
    let account = account.and_then(|before| {
        if bounded_account(account_path)? != before {
            return Err(invalid());
        }
        let is_guest = guest(&before)?;
        Ok((before, is_guest))
    });
    let account_error = account.as_ref().err().map(|error| {
        (
            format!("OEM account observation: {error}"),
            transient(error),
        )
    });
    let boot = boot_fields(&rows, account.as_ref().ok().map(|(_, is_guest)| *is_guest));
    facts.fields_ready = boot.invalid_group.is_none() && !boot.values.is_empty();
    // Identity never leaves this private cache and is never logged.
    let account = account.map(|(account, _)| account).unwrap_or_default();
    Ok(Snapshot {
        identity: format!("{user}\n{multi}\n{account}\n{}", path.display()),
        fields: boot.values,
        service_running,
        input_error: boot
            .invalid_group
            .map(|reason| (reason.into(), false))
            .or(account_error),
    })
}

impl SettingsFacts {
    /// The P6 record fields: categories and integers, never OEM text.
    pub(crate) fn record(&self) -> Vec<(&'static str, String)> {
        vec![
            ("multiuser", self.multiuser.to_string()),
            ("userIdSet", self.user_id_set.to_string()),
            ("account", self.account.to_string()),
            ("dbBranch", self.db_branch.clone()),
            ("dbState", self.db_state.clone()),
            ("HUM_TBOX_DAILY_REPEAT", self.daily_repeat.to_string()),
            ("VehicleAccountInfo", self.account_info.to_string()),
            ("EPS_MODE_SET", self.eps_mode_set.to_string()),
            ("PROP_MODE_SET", self.prop_mode_set.to_string()),
            ("fieldsReady", self.fields_ready.to_string()),
        ]
    }

    /// The four integer settings as text, or why each one is unusable.
    fn settings(&mut self, rows: &BTreeMap<String, String>) {
        let setting = |key: &str| match rows.get(key) {
            None => Setting::Absent,
            Some(value) => match value.parse::<i32>() {
                Ok(value) => Setting::Value(value),
                Err(_) => Setting::Invalid,
            },
        };
        self.daily_repeat = setting("HUM_TBOX_DAILY_REPEAT");
        self.account_info = setting("VehicleAccountInfo");
        self.eps_mode_set = setting("EPS_MODE_SET");
        self.prop_mode_set = setting("PROP_MODE_SET");
    }

    fn database(&mut self, examined: &[(&'static str, &'static str)]) {
        self.db_branch = examined
            .iter()
            .map(|(branch, _)| *branch)
            .collect::<Vec<_>>()
            .join(",");
        self.db_state = examined
            .iter()
            .map(|(_, state)| *state)
            .collect::<Vec<_>>()
            .join(",");
    }

    fn database_refused(&mut self, error: &io::Error) {
        self.db_state = refused_state(error).to_string();
    }
}

fn refused_state(error: &io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::PermissionDenied {
        "denied"
    } else {
        "invalid"
    }
}

/// The account category only; a missing account file reads as guest, and telling
/// them apart would cost another syscall.
fn account_state(account: &io::Result<String>) -> &'static str {
    match account {
        Ok(text) => match guest(text) {
            Ok(true) => "guest",
            Ok(false) => "user",
            Err(_) => "invalid",
        },
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => "denied",
        Err(_) => "invalid",
    }
}

/// A missing file is `absent`; anything else that is not one regular file is `invalid`.
fn database_candidate(candidate: &Path) -> io::Result<(&'static str, Option<PathBuf>)> {
    let path = match std::fs::canonicalize(candidate) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(("absent", None)),
        Err(error) => return Err(error),
    };
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(("found", Some(path))),
        Ok(_) => Ok(("invalid", None)),
        Err(error) => Err(error),
    }
}

struct BootFields {
    values: BTreeMap<String, u8>,
    invalid_group: Option<&'static str>,
}

fn boot_fields(rows: &BTreeMap<String, String>, is_guest: Option<bool>) -> BootFields {
    let by_name = |key: &str, fallback: u8, max: u8| {
        rows.get(key)
            .map_or(Ok(fallback), |value| value.parse::<u8>())
            .ok()
            .filter(|value| *value <= max)
    };
    let mut values = BTreeMap::new();
    let warning = by_name("HUM_TBOX_DAILY_REPEAT", 0, 1);
    if let Some(warning) = warning {
        values.insert("HUM_TBOX_DAILY_REPEAT".into(), warning);
    }
    // ACC2 uses the stored profile for EPS/propulsion and the current
    // account for retention. The pedestrian warning only uses daily repeat.
    let driving = is_guest.and_then(|is_guest| {
        let account = rows
            .get("VehicleAccountInfo")
            .map_or(Ok(1), |value| value.parse::<i32>())
            .ok()?;
        let (eps, power) = if account == 1 {
            (2, 1)
        } else {
            (
                by_name("EPS_MODE_SET", 2, 3)?,
                by_name("PROP_MODE_SET", 1, 3)?,
            )
        };
        Some([
            ("EPS_MODE_SET".into(), eps),
            ("DRIVING_MODE_RETAIN".into(), if is_guest { 1 } else { 2 }),
            ("PROP_MODE_SET".into(), power),
        ])
    });
    let invalid_group = match (warning.is_none(), is_guest.is_some() && driving.is_none()) {
        (true, true) => Some("OEM pedestrian warning and driving settings invalid"),
        (true, false) => Some("OEM pedestrian warning settings invalid"),
        (false, true) => Some("OEM driving settings invalid"),
        (false, false) => None,
    };
    values.extend(driving.into_iter().flatten());
    BootFields {
        values,
        invalid_group,
    }
}

fn bounded_account(path: &Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && path.parent().is_some_and(|parent| parent.is_dir()) =>
        {
            return Ok("guest".into())
        }
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err(invalid());
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    Ok(text.lines().collect())
}

fn guest(account: &str) -> io::Result<bool> {
    if account == "guest" || account.is_empty() {
        return Ok(true);
    }
    let fields: Vec<_> = account.split('%').collect();
    if fields.len() < 5 || fields[4].parse::<i32>().is_err() {
        return Err(invalid());
    }
    Ok(false)
}

fn database_name(user: &str) -> String {
    if user.is_empty() {
        return "qinggan_settings.db".into();
    }
    let hash = user.encode_utf16().fold(0i32, |hash, value| {
        hash.wrapping_mul(31).wrapping_add(i32::from(value))
    });
    if hash == 0 {
        "qinggan_settings.db".into()
    } else {
        format!("qinggan_settings.db_{hash}")
    }
}

fn resolve(user: &str, multi: &str) -> io::Result<PathBuf> {
    resolve_observed(user, multi, &mut SettingsFacts::default())
}

fn resolve_observed(user: &str, multi: &str, facts: &mut SettingsFacts) -> io::Result<PathBuf> {
    let name = database_name(user);
    let (branches, candidates): (&[&str], Vec<PathBuf>) = match multi {
        "1" | "true" | "y" | "yes" | "on" => (
            &["private"],
            vec![PathBuf::from("/private/database/com.qinggan.providers.settings").join(name)],
        ),
        "" | "0" | "false" | "n" | "no" | "off" => (
            &["data-user", "data-user-de"],
            ["/data/user/0", "/data/user_de/0"]
                .iter()
                .map(|root| {
                    Path::new(root)
                        .join("com.qinggan.providers.settings/files/databases")
                        .join(&name)
                })
                .collect(),
        ),
        _ => {
            facts.database(&[("unresolved", "invalid")]);
            return Err(invalid());
        }
    };
    let mut found = std::collections::BTreeSet::new();
    let mut examined: Vec<(&'static str, &'static str)> = Vec::new();
    for (branch, candidate) in branches.iter().zip(candidates.iter()) {
        match database_candidate(candidate.as_path()) {
            Ok(("found", Some(path))) => {
                found.insert(path);
                examined.push((branch, "found"));
            }
            Ok((state, _)) => examined.push((branch, state)),
            Err(error) => {
                examined.push((branch, refused_state(&error)));
                facts.database(&examined);
                return Err(error);
            }
        }
    }
    // Two found files are as unusable as none; the per-branch state names which.
    facts.database(&examined);
    if found.len() != 1 {
        return Err(invalid());
    }
    Ok(found.into_iter().next().unwrap())
}

fn database_identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
        return Err(invalid());
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn ensure_database_identity(path: &Path, before: (u64, u64)) -> io::Result<()> {
    if database_identity(path)? == before {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn scan_stage<T>(stage: &'static str, observed: io::Result<T>) -> Result<T, ScanFailure> {
    observed.map_err(|error| ScanFailure { stage, error })
}

/// The bootstrap trigger as the snapshot reads it: `true` while no OEM CAN service
/// exists. A refusal keeps its historical stage text.
pub(super) fn service_absent(result: Result<ServiceScan, ScanFailure>) -> io::Result<bool> {
    result
        .map(|scan| scan == ServiceScan::Absent)
        .map_err(|failure| stage_error(failure.stage, failure.error))
}

/// Bootstrap defaults are valid only before the OEM CAN service can mutate its command cache.
/// The pid names the service process once it exists; a refusal names its stage.
pub(super) fn bootstrap_ready() -> Result<ServiceScan, ScanFailure> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let mut count = 0;
    for entry in scan_stage("proc inventory", std::fs::read_dir("/proc"))? {
        let entry = scan_stage("proc inventory", entry)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        count += 1;
        if count > 8192 {
            return Err(ScanFailure {
                stage: "proc inventory",
                error: invalid(),
            });
        }
        let path = entry.path();
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(ScanFailure {
                    stage: "proc PID ownership",
                    error,
                })
            }
        };
        if can_service_process(
            metadata.uid(),
            || process_context(&path),
            || {
                let file = match std::fs::File::open(path.join("cmdline")) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => {
                        return Err(ScanFailure {
                            stage: "system UID command line open",
                            error,
                        })
                    }
                };
                let mut bytes = Vec::new();
                scan_stage(
                    "system UID command line read",
                    file.take(4097).read_to_end(&mut bytes),
                )?;
                Ok(Some(bytes))
            },
        )? {
            return Ok(ServiceScan::Present {
                pid: name.parse().unwrap_or(0),
            });
        }
    }
    Ok(ServiceScan::Absent)
}

#[cfg(target_os = "android")]
fn process_context(path: &Path) -> io::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid())?;
    let mut context = [0u8; 256];
    let count = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"security.selinux".as_ptr(),
            context.as_mut_ptr().cast(),
            context.len(),
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(context[..count as usize].to_vec())
}

#[cfg(not(target_os = "android"))]
fn process_context(_: &Path) -> io::Result<Vec<u8>> {
    Err(io::ErrorKind::Unsupported.into())
}

fn can_service_process(
    uid: u32,
    context: impl FnOnce() -> io::Result<Vec<u8>>,
    read: impl FnOnce() -> Result<Option<Vec<u8>>, ScanFailure>,
) -> Result<bool, ScanFailure> {
    // The stock platform-signed CAN APK runs as android.uid.system in system_app.
    // Native system-UID processes are outside this app domain.
    if uid != 1000 {
        return Ok(false);
    }
    let label = match context() {
        Ok(label) => label,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(ScanFailure {
                stage: "process label",
                error,
            })
        }
    };
    if label.strip_suffix(b"\0").unwrap_or(&label) != b"u:r:system_app:s0" {
        return Ok(false);
    }
    let Some(bytes) = read()? else {
        return Ok(false);
    };
    if bytes.len() > 4096 {
        return Err(ScanFailure {
            stage: "system UID command line read",
            error: invalid(),
        });
    }
    Ok(bytes.split(|byte| *byte == 0).next() == Some(b"com.qinggan.canbus.service"))
}

type Callback = unsafe extern "C" fn(
    *mut libc::c_void,
    libc::c_int,
    *mut *mut libc::c_char,
    *mut *mut libc::c_char,
) -> libc::c_int;
struct Sqlite {
    library: *mut libc::c_void,
    open: unsafe extern "C" fn(
        *const libc::c_char,
        *mut *mut libc::c_void,
        libc::c_int,
        *const libc::c_char,
    ) -> libc::c_int,
    close: unsafe extern "C" fn(*mut libc::c_void) -> libc::c_int,
    exec: unsafe extern "C" fn(
        *mut libc::c_void,
        *const libc::c_char,
        Option<Callback>,
        *mut libc::c_void,
        *mut *mut libc::c_char,
    ) -> libc::c_int,
    timeout: unsafe extern "C" fn(*mut libc::c_void, libc::c_int) -> libc::c_int,
    limit: unsafe extern "C" fn(*mut libc::c_void, libc::c_int, libc::c_int) -> libc::c_int,
}
impl Sqlite {
    fn load() -> io::Result<Self> {
        #[cfg(target_os = "android")]
        let path = c"/system/lib64/libsqlite.so";
        #[cfg(target_os = "macos")]
        let path = c"/usr/lib/libsqlite3.dylib";
        #[cfg(all(not(target_os = "android"), not(target_os = "macos")))]
        let path = c"libsqlite3.so.0";
        let library = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if library.is_null() {
            return Err(invalid());
        }
        unsafe fn symbol(library: *mut libc::c_void, name: &CStr) -> io::Result<*mut libc::c_void> {
            let symbol = unsafe { libc::dlsym(library, name.as_ptr()) };
            if symbol.is_null() {
                Err(invalid())
            } else {
                Ok(symbol)
            }
        }
        let result = (|| unsafe {
            Ok(Self {
                library,
                open: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(
                        *const libc::c_char,
                        *mut *mut libc::c_void,
                        libc::c_int,
                        *const libc::c_char,
                    ) -> libc::c_int,
                >(symbol(library, c"sqlite3_open_v2")?),
                close: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*mut libc::c_void) -> libc::c_int,
                >(symbol(library, c"sqlite3_close")?),
                exec: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(
                        *mut libc::c_void,
                        *const libc::c_char,
                        Option<Callback>,
                        *mut libc::c_void,
                        *mut *mut libc::c_char,
                    ) -> libc::c_int,
                >(symbol(library, c"sqlite3_exec")?),
                timeout: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(*mut libc::c_void, libc::c_int) -> libc::c_int,
                >(symbol(library, c"sqlite3_busy_timeout")?),
                limit: std::mem::transmute::<
                    *mut libc::c_void,
                    unsafe extern "C" fn(
                        *mut libc::c_void,
                        libc::c_int,
                        libc::c_int,
                    ) -> libc::c_int,
                >(symbol(library, c"sqlite3_limit")?),
            })
        })();
        if result.is_err() {
            unsafe {
                libc::dlclose(library);
            }
        }
        result
    }
    fn query(&self, db: *mut libc::c_void, sql: &CStr) -> io::Result<Vec<Vec<String>>> {
        unsafe extern "C" fn row(
            out: *mut libc::c_void,
            count: libc::c_int,
            values: *mut *mut libc::c_char,
            _: *mut *mut libc::c_char,
        ) -> libc::c_int {
            let rows = unsafe { &mut *out.cast::<Vec<Vec<String>>>() };
            if rows.len() >= 32 || !(0..=6).contains(&count) {
                return 1;
            }
            let mut columns = Vec::new();
            for index in 0..count as usize {
                let value = unsafe { *values.add(index) };
                if value.is_null() {
                    return 1;
                }
                let value = unsafe { CStr::from_ptr(value) };
                if value.to_bytes().len() > 4096 {
                    return 1;
                }
                let Ok(value) = value.to_str() else {
                    return 1;
                };
                columns.push(value.into());
            }
            rows.push(columns);
            0
        }
        let mut rows = Vec::<Vec<String>>::new();
        if unsafe {
            (self.exec)(
                db,
                sql.as_ptr(),
                Some(row),
                (&mut rows as *mut Vec<Vec<String>>).cast(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            return Err(invalid());
        }
        Ok(rows)
    }
}
impl Drop for Sqlite {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.library);
        }
    }
}

fn read(path: &Path) -> io::Result<BTreeMap<String, String>> {
    let api = Sqlite::load()?;
    let path = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| invalid())?;
    let mut db = std::ptr::null_mut();
    if unsafe { (api.open)(path.as_ptr(), &mut db, 1, std::ptr::null()) } != 0 {
        if !db.is_null() {
            unsafe {
                (api.close)(db);
            }
        }
        return Err(invalid());
    }
    let result = (|| {
        unsafe {
            (api.limit)(db, 0, 16384);
            (api.limit)(db, 1, 4096);
        }
        if unsafe { (api.timeout)(db, 10) } != 0 {
            return Err(invalid());
        }
        api.query(db, c"BEGIN")?;
        let schema = api.query(
            db,
            c"SELECT name,type FROM pragma_table_info('system') ORDER BY cid",
        )?;
        if schema
            != vec![
                vec!["_id".to_string(), "INTEGER".to_string()],
                vec!["name".to_string(), "TEXT".to_string()],
                vec!["value".to_string(), "TEXT".to_string()],
            ]
        {
            return Err(invalid());
        }
        let rows = api.query(db, c"SELECT name,hex(value),typeof(value) FROM system WHERE name IN ('EPS_MODE_SET','PROP_MODE_SET','HUM_TBOX_DAILY_REPEAT','VehicleAccountInfo')")?;
        let mut values = BTreeMap::new();
        for row in rows {
            if row.len() != 3 || row[2] != "text" {
                return Err(invalid());
            }
            let value = String::from_utf8(hex::decode(&row[1]).map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
            if value.as_bytes().contains(&0) || values.insert(row[0].clone(), value).is_some() {
                return Err(invalid());
            }
        }
        api.query(db, c"COMMIT")?;
        Ok(values)
    })();
    if result.is_err() {
        let _ = api.query(db, c"ROLLBACK");
    }
    unsafe {
        (api.close)(db);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(error: io::Error) -> ScanFailure {
        ScanFailure {
            stage: "fixture",
            error,
        }
    }

    #[test]
    fn bootstrap_scan_skips_unrelated_root_without_opening_its_cmdline() {
        for uid in [0, 1001, 10000] {
            assert!(!can_service_process(
                uid,
                || panic!("foreign context read"),
                || { panic!("foreign cmdline opened") }
            )
            .unwrap());
        }
    }

    #[test]
    fn bootstrap_scan_keeps_unreadable_system_candidates_fail_closed() {
        // P4: a refusal names the stage that refused it.
        let label = can_service_process(
            1000,
            || Err(io::ErrorKind::PermissionDenied.into()),
            || panic!("unidentified process cmdline opened"),
        )
        .unwrap_err();
        assert_eq!(label.stage, "process label");
        assert_eq!(label.error.kind(), io::ErrorKind::PermissionDenied);
        let opened = can_service_process(
            1000,
            || Ok(b"u:r:system_app:s0".to_vec()),
            || Err(refused(io::ErrorKind::PermissionDenied.into())),
        )
        .unwrap_err();
        assert_eq!(opened.error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            !can_service_process(1000, || Ok(b"u:r:system_app:s0".to_vec()), || Ok(None)).unwrap()
        );
        assert!(!can_service_process(
            1000,
            || Ok(b"u:r:system_app:s0".to_vec()),
            || Ok(Some(b"other.service\0".to_vec()))
        )
        .unwrap());
        assert!(can_service_process(
            1000,
            || Ok(b"u:r:system_app:s0".to_vec()),
            || { Ok(Some(b"com.qinggan.canbus.service\0argument\0".to_vec())) }
        )
        .unwrap());
        assert!(!can_service_process(
            1000,
            || Ok(b"u:r:system_app:s0".to_vec()),
            || { Ok(Some(b"com.qinggan.canbus.service:other\0".to_vec())) }
        )
        .unwrap());
        assert!(can_service_process(
            1000,
            || Ok(b"u:r:system_app:s0".to_vec()),
            || Ok(Some(vec![0; 4097]))
        )
        .is_err());
    }

    #[test]
    fn unrelated_native_services_are_excluded_by_label_without_reading_cmdline() {
        for label in [
            b"u:r:servicemanager:s0".as_slice(),
            b"u:r:hwservicemanager:s0\0",
            b"u:r:vndservicemanager:s0",
            b"u:r:hal_keymaster_default:s0",
            b"u:r:hal_allocator_default:s0",
            b"u:r:hal_configstore_default:s0",
            b"u:r:can_simulator:s0",
            b"u:r:hal_:s0",
            b"u:r:hal_configstore_default:s0\0extra",
            b"u:r:hwservicemanager_fake:s0",
            b"u:r:hwservicemanager:s0\0extra",
            b"u:r:thermalserviced:s0",
            b"u:r:surfaceflinger:s0",
            b"u:r:gatekeeperd:s0",
            b"u:r:system_server:s0",
        ] {
            assert!(!can_service_process(
                1000,
                || Ok(label.to_vec()),
                || { panic!("unrelated native service cmdline opened") }
            )
            .unwrap());
        }
        for label in [b"u:r:system_app:s0".as_slice(), b"u:r:system_app:s0\0"] {
            let refused = can_service_process(
                1000,
                || Ok(label.to_vec()),
                || {
                    Err(ScanFailure {
                        stage: "system UID command line open",
                        error: io::ErrorKind::PermissionDenied.into(),
                    })
                },
            )
            .unwrap_err();
            assert_eq!(refused.error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn snapshot_errors_keep_their_historical_stage_text() {
        // Only a permission denial carries its stage, as before the scan was typed.
        let denied = service_absent(Err(ScanFailure {
            stage: "process label",
            error: io::Error::from_raw_os_error(libc::EACCES),
        }))
        .unwrap_err()
        .to_string();
        assert_eq!(denied, "process label: Permission denied (os error 13)");
        let other = service_absent(Err(ScanFailure {
            stage: "proc inventory",
            error: io::Error::from_raw_os_error(libc::ENOENT),
        }))
        .unwrap_err()
        .to_string();
        assert_eq!(other, "No such file or directory (os error 2)");
        assert!(service_absent(Ok(ServiceScan::Absent)).unwrap());
        assert!(!service_absent(Ok(ServiceScan::Present { pid: 7 })).unwrap());
    }

    #[test]
    fn unavailable_snapshot_backs_off_inventory_without_admitting_bootstrap() {
        let (results, result) = mpsc::sync_channel(1);
        let (request, requests) = mpsc::sync_channel(1);
        let captured = Stamp::now();
        results
            .send(Observation::Snapshot(
                captured,
                Err(io::ErrorKind::PermissionDenied.into()),
                SettingsFacts::default(),
            ))
            .unwrap();
        let mut inputs = Inputs::fixture(BTreeMap::new());
        inputs.result = result;
        inputs.request = request;
        inputs.pending = true;
        let _ = inputs.poll();
        assert_eq!(inputs.next, captured.at + Duration::from_secs(1));
        assert!(inputs.snapshot.is_none());
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Unavailable);
        assert!(requests.try_recv().is_err());
    }

    #[test]
    fn pending_input_observation_never_blocks_poll_and_recovers_after_retry() {
        let (results, result) = mpsc::sync_channel(3);
        let (request, requests) = mpsc::sync_channel(1);
        let mut inputs = Inputs::fixture(BTreeMap::new());
        inputs.result = result;
        inputs.request = request;
        let _ = inputs.poll();
        assert!(requests.try_recv().is_ok());
        let started = Instant::now();
        for _ in 0..100 {
            let _ = inputs.poll();
        }
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(requests.try_recv().is_err());
        results
            .send(Observation::Snapshot(
                Stamp::now(),
                Err(io::ErrorKind::WouldBlock.into()),
                SettingsFacts::default(),
            ))
            .unwrap();
        let _ = inputs.poll();
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Unavailable);
        assert!(requests.try_recv().is_err());
        inputs.next = Instant::now();
        let _ = inputs.poll();
        assert!(requests.try_recv().is_ok());
        results
            .send(Observation::Snapshot(
                Stamp::now(),
                Ok(Snapshot {
                    identity: "fixture-ready".into(),
                    fields: BTreeMap::from([("EPS_MODE_SET".into(), 2)]),
                    service_running: false,
                    input_error: None,
                }),
                SettingsFacts::default(),
            ))
            .unwrap();
        let _ = inputs.poll();
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Value(vec![2]));
    }

    fn fixture(sql: &CStr) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::Builder::new()
            .prefix("native-inputs-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let path = root.path().join("settings.db");
        let api = Sqlite::load().unwrap();
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut db = std::ptr::null_mut();
        assert_eq!(
            unsafe { (api.open)(name.as_ptr(), &mut db, 6, std::ptr::null()) },
            0
        );
        api.query(db, sql).unwrap();
        assert_eq!(unsafe { (api.close)(db) }, 0);
        (root, path)
    }

    #[test]
    fn read_only_snapshot_probes_schema_and_retains_distinct_missing_keys() {
        let (_root, path) = fixture(c"CREATE TABLE system(_id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE ON CONFLICT REPLACE,value TEXT); INSERT INTO system(name,value) VALUES('EPS_MODE_SET','3'),('HUM_TBOX_DAILY_REPEAT','1')");
        let before = std::fs::read(&path).unwrap();
        let rows = read(&path).unwrap();
        assert_eq!(rows.get("EPS_MODE_SET").map(String::as_str), Some("3"));
        assert!(!rows.contains_key("PROP_MODE_SET"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn read_only_snapshot_rejects_wrong_schema_duplicate_and_null_values() {
        for sql in [
            c"CREATE TABLE system(name TEXT,value TEXT)",
            c"CREATE TABLE system(_id INTEGER,name TEXT,value TEXT); INSERT INTO system VALUES(1,'EPS_MODE_SET','1'),(2,'EPS_MODE_SET','2')",
            c"CREATE TABLE system(_id INTEGER,name TEXT,value TEXT); INSERT INTO system VALUES(1,'EPS_MODE_SET',NULL)",
            c"CREATE TABLE system(_id INTEGER,name TEXT,value TEXT); INSERT INTO system VALUES(1,'EPS_MODE_SET','1'||char(0)||'junk')",
        ] {
            let (_root, path) = fixture(sql);
            assert!(read(&path).is_err());
        }
    }

    #[test]
    fn powertrain_probe_error_does_not_become_an_unknown_success() {
        let mut inputs = Inputs::fixture(BTreeMap::new());
        inputs.observe_powertrain(Err("probe failed".into()));
        assert_eq!(inputs.powertrain(), None);
        assert_eq!(inputs.powertrain_error(), Some("probe failed"));
        inputs.observe_powertrain(Ok(None));
        assert_eq!(inputs.powertrain(), Some(None));
        assert_eq!(inputs.powertrain_error(), None);
        inputs.observe_powertrain(Ok(Some("hybrid")));
        assert_eq!(inputs.powertrain(), Some(Some("hybrid")));
        assert_eq!(inputs.powertrain_error(), None);
        inputs.observe_powertrain(Err("probe failed again".into()));
        assert_eq!(inputs.powertrain(), Some(Some("hybrid")));
        assert_eq!(inputs.powertrain_error(), Some("probe failed again"));
    }

    #[test]
    fn custom_user_uses_java_utf16_hash_and_malformed_account_is_not_guest() {
        assert_eq!(database_name(""), "qinggan_settings.db");
        assert_eq!(database_name("abc"), "qinggan_settings.db_96354");
        assert_eq!(database_name("😀"), "qinggan_settings.db_1772899");
        assert!(guest("guest").unwrap());
        assert!(!guest("n%p%1%a%12").unwrap());
        assert!(guest("broken").is_err());
        assert!(guest("n%p%1%a%not-a-number").is_err());
    }
    #[test]
    fn queued_old_snapshot_is_not_refreshed_when_owner_receives_it() {
        let (results, result) = mpsc::sync_channel(1);
        let (request, _requests) = mpsc::sync_channel(1);
        let old = Stamp {
            at: Instant::now() - Duration::from_secs(2),
            boot_ms: crate::startup::boot_ms()
                .ok()
                .and_then(|now| now.checked_sub(2000)),
        };
        results
            .send(Observation::Snapshot(
                old,
                Ok(Snapshot {
                    identity: "fixture".into(),
                    fields: BTreeMap::from([("EPS_MODE_SET".into(), 3)]),
                    service_running: false,
                    input_error: None,
                }),
                SettingsFacts::default(),
            ))
            .unwrap();
        let mut inputs = Inputs {
            result,
            request,
            snapshot: None,
            observed: Stamp::now(),
            next: Instant::now(),
            pending: true,
            probe_powertrain: false,
            bootstrap: true,
            powertrain_error: None,
            error: None,
            service_seen: false,
            powertrain: None,
            fence: Arc::new(AtomicU64::new(1)),
            scan_failures: Cadence::default(),
            settings: Cadence::default(),
            scans: 0,
        };
        let _ = inputs.poll();
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Unavailable);
        assert!(inputs.snapshot.is_none());
    }

    /// A worker channel of capacity `n` feeding one owner-side `Inputs`.
    fn worker(n: usize) -> (mpsc::SyncSender<Observation>, Inputs) {
        let (results, result) = mpsc::sync_channel(n);
        let (request, _requests) = mpsc::sync_channel(1);
        let mut inputs = Inputs::fixture(BTreeMap::new());
        inputs.result = result;
        inputs.request = request;
        inputs.next = Instant::now() + Duration::from_secs(3600);
        (results, inputs)
    }

    fn snapshot(running: bool, facts: SettingsFacts) -> Observation {
        Observation::Snapshot(
            Stamp::now(),
            Ok(Snapshot {
                identity: "fixture".into(),
                fields: BTreeMap::new(),
                service_running: running,
                input_error: None,
            }),
            facts,
        )
    }

    /// The probe events of one poll, as kind tokens.
    fn probes(inputs: &mut Inputs) -> Vec<&'static str> {
        inputs
            .poll()
            .into_iter()
            .map(|event| match event {
                Event::ServiceSeen { .. } => "seen",
                Event::ScanFailed { stage, .. } => {
                    assert_eq!(stage, "proc inventory");
                    "failed"
                }
                Event::SettingsObserved { .. } => "settings",
                _ => "other",
            })
            .collect()
    }

    fn refusal(errno: i32) -> Observation {
        Observation::Scan {
            result: Err(ScanFailure {
                stage: "proc inventory",
                error: io::Error::from_raw_os_error(errno),
            }),
            scan_ms: 3,
            scans: 1,
        }
    }

    #[test]
    fn a_refused_scan_stream_is_one_record_per_distinct_refusal() {
        // P4: a thousand identical refusals are one record. A changed errno inside
        // the interval waits for it, and a known refusal is never repeated.
        let (results, mut inputs) = worker(4);
        results.send(refusal(libc::EACCES)).unwrap();
        assert_eq!(probes(&mut inputs), ["failed"]);
        for _ in 0..1000 {
            results.send(refusal(libc::EACCES)).unwrap();
            assert_eq!(probes(&mut inputs), Vec::<&str>::new());
        }
        results.send(refusal(libc::ENOENT)).unwrap();
        assert!(
            probes(&mut inputs).is_empty(),
            "inside the five second interval"
        );
        inputs.scan_failures.elapsed();
        results.send(refusal(libc::ENOENT)).unwrap();
        assert_eq!(probes(&mut inputs), ["failed"]);
        inputs.scan_failures.elapsed();
        results.send(refusal(libc::ENOENT)).unwrap();
        assert!(
            probes(&mut inputs).is_empty(),
            "a known refusal is not a change"
        );
        assert_eq!(inputs.scan_failures.emitted(), 2);
        assert!(!inputs.service_seen);
    }

    #[test]
    fn the_first_sight_of_the_service_is_reported_once_with_its_pid() {
        // P5: later scans, snapshots and epochs never repeat the first sight.
        let (results, mut inputs) = worker(6);
        results
            .send(Observation::Scan {
                result: Ok(ServiceScan::Absent),
                scan_ms: 2,
                scans: 1,
            })
            .unwrap();
        assert!(probes(&mut inputs).is_empty());
        assert!(!inputs.service_seen);
        results
            .send(Observation::Scan {
                result: Ok(ServiceScan::Present { pid: 4242 }),
                scan_ms: 7,
                scans: 9,
            })
            .unwrap();
        results
            .send(Observation::Scan {
                result: Ok(ServiceScan::Present { pid: 4242 }),
                scan_ms: 7,
                scans: 10,
            })
            .unwrap();
        results
            .send(snapshot(true, SettingsFacts::default()))
            .unwrap();
        let events = inputs.poll();
        assert!(matches!(
            &events[..],
            [
                Event::ServiceSeen {
                    pid: Some(4242),
                    scan_ms: Some(7),
                    scans: 9,
                },
                Event::SettingsObserved { .. }
            ]
        ));
        assert!(inputs.service_seen);
        // A snapshot that finds the service before any scan names no pid.
        let (results, mut inputs) = worker(2);
        inputs.scans = 4;
        results
            .send(snapshot(true, SettingsFacts::default()))
            .unwrap();
        let events = inputs.poll();
        assert!(matches!(
            &events[..],
            [
                Event::ServiceSeen {
                    pid: None,
                    scan_ms: None,
                    scans: 4,
                },
                Event::SettingsObserved { .. }
            ]
        ));
        assert!(inputs.service_seen);
    }

    #[test]
    fn settings_records_follow_changes_only_and_stop_at_forty_per_process() {
        // P6: an unchanged observation is never repeated, whatever the scan rate.
        let (results, mut inputs) = worker(6);
        let facts = SettingsFacts {
            user_id_set: true,
            multiuser: "0",
            account: "guest",
            db_branch: "data-user,data-user-de".into(),
            db_state: "found".into(),
            daily_repeat: Setting::Value(1),
            account_info: Setting::Absent,
            eps_mode_set: Setting::Value(2),
            prop_mode_set: Setting::Value(1),
            fields_ready: true,
        };
        results.send(snapshot(false, facts.clone())).unwrap();
        assert_eq!(probes(&mut inputs), ["settings"]);
        for _ in 0..1000 {
            results.send(snapshot(false, facts.clone())).unwrap();
            assert_eq!(probes(&mut inputs), Vec::<&str>::new());
        }
        // A changed observation inside the interval is not recorded.
        let mut changed = facts.clone();
        changed.account = "user";
        results.send(snapshot(false, changed.clone())).unwrap();
        assert!(
            probes(&mut inputs).is_empty(),
            "inside the one second interval"
        );
        // Distinct observations one second apart are recorded until the budget ends.
        for index in 0..1000 {
            inputs.settings.elapsed();
            changed.daily_repeat = Setting::Value(index);
            results.send(snapshot(false, changed.clone())).unwrap();
            let recorded = probes(&mut inputs);
            assert_eq!(
                recorded,
                if (index as usize) < SETTINGS_RECORDS - 1 {
                    vec!["settings"]
                } else {
                    Vec::<&str>::new()
                }
            );
        }
        assert_eq!(inputs.settings.emitted(), SETTINGS_RECORDS);
        let rendered = format!(
            "{}|{}|{}|{}|{}|{}",
            facts.daily_repeat,
            facts.account_info,
            facts.eps_mode_set,
            Setting::Invalid,
            Setting::Unknown,
            facts.prop_mode_set
        );
        assert_eq!(rendered, "1|absent|2|invalid|unknown|1");
    }

    #[test]
    fn settings_facts_name_categories_and_integers_but_never_oem_text() {
        // P6 carries no account, user or path text: categories and integers only.
        assert_eq!(account_state(&Ok("guest".into())), "guest");
        assert_eq!(account_state(&Ok(String::new())), "guest");
        assert_eq!(account_state(&Ok("n%p%1%a%12".into())), "user");
        assert_eq!(account_state(&Ok("broken".into())), "invalid");
        assert_eq!(
            account_state(&Err(io::ErrorKind::PermissionDenied.into())),
            "denied"
        );
        assert_eq!(
            account_state(&Err(io::ErrorKind::NotFound.into())),
            "invalid"
        );
        let mut facts = SettingsFacts::default();
        facts.settings(&BTreeMap::from([
            ("HUM_TBOX_DAILY_REPEAT".into(), "1".into()),
            ("EPS_MODE_SET".into(), "300".into()),
            ("PROP_MODE_SET".into(), "malformed".into()),
        ]));
        assert_eq!(facts.daily_repeat, Setting::Value(1));
        assert_eq!(facts.account_info, Setting::Absent);
        assert_eq!(facts.eps_mode_set, Setting::Value(300));
        assert_eq!(facts.prop_mode_set, Setting::Invalid);
        assert_eq!(refused_state(&io::ErrorKind::NotFound.into()), "invalid");
    }

    #[test]
    fn database_candidates_report_their_branch_and_state() {
        let root = tempfile::Builder::new()
            .prefix("native-inputs-candidates-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let file = root.path().join("qinggan_settings.db");
        std::fs::write(&file, b"fixture").unwrap();
        assert!(matches!(database_candidate(&file), Ok(("found", Some(_)))));
        assert_eq!(
            database_candidate(&root.path().join("missing.db")).unwrap(),
            ("absent", None)
        );
        assert_eq!(
            database_candidate(&root.path().join("missing/dir")).unwrap(),
            ("absent", None)
        );
        assert_eq!(database_candidate(root.path()).unwrap(), ("invalid", None));
        let mut facts = SettingsFacts::default();
        assert!(resolve_observed("user", "other", &mut facts).is_err());
        assert_eq!(
            (facts.db_branch.as_str(), facts.db_state.as_str()),
            ("unresolved", "invalid")
        );
        facts = SettingsFacts::default();
        // No host has the OEM database branches; both candidates are absent.
        assert!(resolve_observed("", "0", &mut facts).is_err());
        assert_eq!(
            (facts.db_branch.as_str(), facts.db_state.as_str()),
            ("data-user,data-user-de", "absent,absent")
        );
    }

    #[test]
    fn wal_read_observes_committed_rows_without_checkpoint_or_database_write() {
        let (_root, path) = fixture(c"CREATE TABLE system(_id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE ON CONFLICT REPLACE,value TEXT)");
        let api = Sqlite::load().unwrap();
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut db = std::ptr::null_mut();
        assert_eq!(
            unsafe { (api.open)(name.as_ptr(), &mut db, 2, std::ptr::null()) },
            0
        );
        api.query(db, c"PRAGMA journal_mode=WAL").unwrap();
        api.query(
            db,
            c"INSERT INTO system(name,value) VALUES('EPS_MODE_SET','3')",
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            read(&path).unwrap().get("EPS_MODE_SET").map(String::as_str),
            Some("3")
        );
        api.query(
            db,
            c"BEGIN; UPDATE system SET value='1' WHERE name='EPS_MODE_SET'",
        )
        .unwrap();
        assert_eq!(
            read(&path).unwrap().get("EPS_MODE_SET").map(String::as_str),
            Some("3")
        );
        api.query(db, c"ROLLBACK").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(unsafe { (api.close)(db) }, 0);
    }
    #[test]
    fn same_path_database_replacement_cannot_keep_the_old_inode_authority() {
        let (root, path) = fixture(c"CREATE TABLE system(_id INTEGER,name TEXT,value TEXT)");
        let before = database_identity(&path).unwrap();
        let replacement = root.path().join("replacement.db");
        std::fs::write(&replacement, std::fs::read(&path).unwrap()).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert!(ensure_database_identity(&path, before).is_err());
    }
    #[test]
    fn guest_boot_defaults_are_not_reused_after_the_oem_service_is_observed() {
        let rows = BTreeMap::from([
            ("EPS_MODE_SET".into(), "3".into()),
            ("PROP_MODE_SET".into(), "2".into()),
        ]);
        let boot = boot_fields(&rows, Some(true)).values;
        assert_eq!(boot.get("EPS_MODE_SET"), Some(&2));
        assert_eq!(boot.get("PROP_MODE_SET"), Some(&1));
        let mut inputs = Inputs::fixture(boot);
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Value(vec![2]));
        inputs.service_seen = true;
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Unavailable);
        inputs.snapshot.as_mut().unwrap().service_running = false;
        assert_eq!(inputs.read(&["EPS_MODE_SET"]), Read::Unavailable);
        let mut rows = rows;
        rows.insert("VehicleAccountInfo".into(), "2".into());
        let login = boot_fields(&rows, Some(false)).values;
        assert_eq!(login.get("EPS_MODE_SET"), Some(&3));
        assert_eq!(login.get("PROP_MODE_SET"), Some(&2));
    }
    #[test]
    fn acc_restore_flag_and_current_account_have_distinct_startup_authority() {
        let mut rows = BTreeMap::from([
            ("VehicleAccountInfo".into(), "1".into()),
            ("EPS_MODE_SET".into(), "3".into()),
            ("PROP_MODE_SET".into(), "2".into()),
        ]);
        let logged_in_now = boot_fields(&rows, Some(false)).values;
        assert_eq!(logged_in_now.get("EPS_MODE_SET"), Some(&2));
        assert_eq!(logged_in_now.get("PROP_MODE_SET"), Some(&1));
        assert_eq!(logged_in_now.get("DRIVING_MODE_RETAIN"), Some(&2));
        rows.insert("VehicleAccountInfo".into(), "2".into());
        let guest_now = boot_fields(&rows, Some(true)).values;
        assert_eq!(guest_now.get("EPS_MODE_SET"), Some(&3));
        assert_eq!(guest_now.get("PROP_MODE_SET"), Some(&2));
        assert_eq!(guest_now.get("DRIVING_MODE_RETAIN"), Some(&1));
    }

    #[test]
    fn unavailable_account_blocks_forced_ev_but_retains_the_warning_field() {
        let rows = BTreeMap::from([
            ("HUM_TBOX_DAILY_REPEAT".into(), "1".into()),
            ("VehicleAccountInfo".into(), "2".into()),
            ("EPS_MODE_SET".into(), "3".into()),
            ("PROP_MODE_SET".into(), "2".into()),
        ]);
        let mut inputs = Inputs::fixture(boot_fields(&rows, None).values);
        assert_eq!(
            inputs.read(&["HUM_TBOX_DAILY_REPEAT"]),
            Read::Value(vec![1])
        );
        assert_eq!(
            inputs.read(&["EPS_MODE_SET", "DRIVING_MODE_RETAIN", "PROP_MODE_SET"]),
            Read::Unavailable
        );
        inputs.snapshot.as_mut().unwrap().fields = boot_fields(&rows, Some(false)).values;
        assert_eq!(
            inputs.read(&["EPS_MODE_SET", "DRIVING_MODE_RETAIN", "PROP_MODE_SET"]),
            Read::Value(vec![3, 2, 2])
        );
    }

    #[test]
    fn invalid_early_fields_block_only_commands_that_depend_on_them() {
        const WARNING: [&str; 1] = ["HUM_TBOX_DAILY_REPEAT"];
        const DRIVING: [&str; 3] = ["EPS_MODE_SET", "DRIVING_MODE_RETAIN", "PROP_MODE_SET"];
        let mut rows = BTreeMap::from([
            (WARNING[0].into(), "1".into()),
            ("VehicleAccountInfo".into(), "2".into()),
            (DRIVING[0].into(), "malformed".into()),
            (DRIVING[2].into(), "2".into()),
        ]);
        let boot = boot_fields(&rows, Some(false));
        assert_eq!(boot.invalid_group, Some("OEM driving settings invalid"));
        let inputs = Inputs::fixture(boot.values);
        assert_eq!(inputs.read(&WARNING), Read::Value(vec![1]));
        assert_eq!(inputs.read(&DRIVING), Read::Unavailable);

        rows.insert(DRIVING[0].into(), "3".into());
        rows.insert(WARNING[0].into(), "2".into());
        let boot = boot_fields(&rows, Some(false));
        assert_eq!(
            boot.invalid_group,
            Some("OEM pedestrian warning settings invalid")
        );
        let inputs = Inputs::fixture(boot.values);
        assert_eq!(inputs.read(&WARNING), Read::Unavailable);
        assert_eq!(inputs.read(&DRIVING), Read::Value(vec![3, 2, 2]));
    }
}
