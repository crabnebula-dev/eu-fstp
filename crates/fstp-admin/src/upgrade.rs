//! `fstp-admin upgrade`, `rollback` and `releases`: switch a running
//! host to a release tarball, or back to an installed release.
//!
//! A release tarball holds one directory `fstp-<version>/` with `bin/`,
//! `share/fstp/` and `VERSION`. The host keeps:
//!
//! ```text
//! /opt/fstp/releases/<version>/   one unpacked tarball
//! /opt/fstp/current               a link to the live release
//! <paths.bin>/fstp-*              links into /opt/fstp/current/bin
//! <paths.share>                   a link to /opt/fstp/current/share/fstp
//! ```
//!
//! [`upgrade`] copies the tarball while hashing it, so the bytes checked
//! are the bytes unpacked, and refuses anything that is not a release
//! ([`check_tree`]). It backs up, pauses the `fstp-admin-*` timers, stops
//! the services, switches the links, and runs the new release's own
//! `fstp-admin setup` and `status` as child processes ([`Host`]).
//!
//! When setup fails, or a healthy host turns unhealthy, a release that
//! ships no new migration switches back by itself. One that does stays
//! live, since old code must not open a migrated database, and the admin
//! gets the `restore --to` time and the `rollback` command.

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::Services;
use crate::fail::{FAILED, OK, USAGE};
use crate::layout::Layout;
use crate::say::{Part, err, out};

/// The binaries a release must hold, the ones `fstp-admin` drives.
pub const BINARIES: [&str; 9] = [
    "fstp-admin",
    "fstp-cell",
    "fstp-vault",
    "fstp-witness",
    "fstp-edge",
    "fstp-control",
    "fstp-pgagent",
    "fstp-backup",
    "fstp-keyd",
];

/// The directories under `share/fstp` a release must hold: the migration
/// sets `fstp-admin` applies and the web assets the cell and the vault
/// load.
pub const SHARE_DIRS: [&str; 5] = [
    "migrations/app",
    "migrations/vault",
    "web/auth",
    "web/vault",
    "web/app",
];

/// The largest tarball accepted. A pilot tarball is about 30 MB.
pub const MAX_TARBALL: u64 = 1 << 30;

/// The most files and directories a release may hold.
pub const MAX_ENTRIES: usize = 20_000;

/// The deepest directory a release may hold.
const MAX_DEPTH: usize = 16;

/// Releases kept on the host, besides the live and the previous one.
pub const KEEP: usize = 5;

/// Where the releases live.
pub const ROOT: &str = "/opt/fstp";

/// The tar program.
pub const TAR: &str = "/usr/bin/tar";

/// A release version: `v<major>.<minor>.<patch>` with an optional
/// `-<pre-release>` of letters, digits and dots, at most 64 bytes. It is
/// the directory name under `releases/`, so it never holds a slash.
///
/// Versions order as Semantic Versioning 2.0.0 orders them: by the three
/// numbers, then a pre-release below its release, then the pre-release
/// identifiers one by one. Two spellings of one precedence, such as
/// `v1.0.0` and `v01.0.0`, order by their text, so the order agrees with
/// equality.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Version(String);

impl Ord for Version {
    fn cmp(&self, other: &Version) -> Ordering {
        self.precedence(other).then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Version {
    /// The Semantic Versioning precedence of `self` against `other`.
    fn precedence(&self, other: &Version) -> Ordering {
        fn split(v: &Version) -> ([u64; 3], Option<&str>) {
            let rest = v.0.strip_prefix('v').unwrap_or(&v.0);
            let (core, pre) = match rest.split_once('-') {
                Some((c, p)) => (c, Some(p)),
                None => (rest, None),
            };
            let mut n = [0u64; 3];
            for (slot, part) in n.iter_mut().zip(core.split('.')) {
                *slot = part.parse().unwrap_or(0);
            }
            (n, pre)
        }
        fn ident(a: &str, b: &str) -> Ordering {
            let num = |s: &str| {
                (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                    .then(|| s.trim_start_matches('0').to_owned())
            };
            match (num(a), num(b)) {
                // Digits only: by value, as numbers of any length.
                (Some(x), Some(y)) => x.len().cmp(&y.len()).then_with(|| x.cmp(&y)),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => a.cmp(b),
            }
        }
        let (an, ap) = split(self);
        let (bn, bp) = split(other);
        an.cmp(&bn).then_with(|| match (ap, bp) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                let mut x = a.split('.');
                let mut y = b.split('.');
                loop {
                    match (x.next(), y.next()) {
                        (None, None) => return Ordering::Equal,
                        (None, Some(_)) => return Ordering::Less,
                        (Some(_), None) => return Ordering::Greater,
                        (Some(i), Some(j)) => match ident(i, j) {
                            Ordering::Equal => {}
                            o => return o,
                        },
                    }
                }
            }
        })
    }

    /// Parses a version, or `None`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Version> {
        if s.len() > 64 {
            return None;
        }
        let rest = s.strip_prefix('v')?;
        let (core, pre) = match rest.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (rest, None),
        };
        let numbers_ok = core.split('.').count() == 3
            && core
                .split('.')
                .all(|n| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()));
        let pre_ok = pre.is_none_or(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                && !p.split('.').any(str::is_empty)
        });
        (numbers_ok && pre_ok).then(|| Version(s.to_owned()))
    }

    /// The version as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A SHA-256 digest, written as 64 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Parses 64 lowercase hex digits, or `None`.
    #[must_use]
    pub fn parse(hex: &str) -> Option<Digest> {
        if hex.len() != 64 {
            return None;
        }
        let mut d = [0u8; 32];
        for (byte, pair) in d.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let [hi, lo] = pair else { return None };
            *byte = (nibble(*hi)? << 4) | nibble(*lo)?;
        }
        Some(Digest(d))
    }

    /// The digest as 64 lowercase hex digits.
    #[must_use]
    pub fn hex(&self) -> String {
        use std::fmt::Write as _;
        self.0.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

/// The places `upgrade` works in.
#[derive(Clone, Debug)]
pub struct Places {
    /// `/opt/fstp`: `releases/`, `current`, `incoming/` and the lock.
    pub root: PathBuf,
    /// The host state directory for administration and database clusters.
    pub state: PathBuf,
    /// Where the binary links go, `paths.bin`.
    pub bin: PathBuf,
    /// The share link, `paths.share`.
    pub share: PathBuf,
    /// The upgrade log, one line per step.
    pub log: PathBuf,
    /// The systemd unit directory.
    pub units: PathBuf,
    /// The tar program.
    pub tar: PathBuf,
    /// Whether to make every unpacked file root's. Off in tests only.
    pub own_as_root: bool,
}

impl Places {
    /// The places of a host.
    #[must_use]
    pub fn of(layout: &Layout) -> Places {
        Places {
            root: PathBuf::from(ROOT),
            state: layout.cfg.paths.state.clone(),
            bin: layout.cfg.paths.bin.clone(),
            share: layout.cfg.paths.share.clone(),
            log: layout.admin_dir().join("upgrades.log"),
            units: layout.unit_dir().to_owned(),
            tar: PathBuf::from(TAR),
            own_as_root: true,
        }
    }

    fn has_state(&self) -> Result<bool, UpgradeFail> {
        for dir in ["admin", "pg/app", "pg/vault"] {
            if self
                .state
                .join(dir)
                .try_exists()
                .map_err(|_| UpgradeFail::Io("the host state"))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The releases directory.
    #[must_use]
    pub fn releases(&self) -> PathBuf {
        self.root.join("releases")
    }

    /// The directory of release `v`.
    #[must_use]
    pub fn release(&self, v: &Version) -> PathBuf {
        self.releases().join(v.as_str())
    }

    /// The link to the live release.
    #[must_use]
    pub fn current(&self) -> PathBuf {
        self.root.join("current")
    }

    /// The root-only directory a tarball is copied into.
    #[must_use]
    pub fn incoming(&self) -> PathBuf {
        self.root.join("incoming")
    }

    /// The `fstp-admin` link.
    #[must_use]
    pub fn admin(&self) -> PathBuf {
        self.bin.join("fstp-admin")
    }
}

/// Why `upgrade` or `rollback` refused before it changed anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not run as root.
    NotRoot,
    /// The host runs its services directly, not under systemd.
    NotSystemd,
    /// An existing host needs its configuration before switching releases.
    NeedsConfig,
    /// PostgreSQL and the backup child both need the configured backup executable.
    BackupTool(PathBuf),
    /// The PostgreSQL service account, which runs the backup executable,
    /// could not be resolved.
    NoDatabaseAccount,
    /// Another upgrade or rollback runs.
    Busy,
    /// The tarball does not match its SHA-256.
    Digest,
    /// The tarball is larger than [`MAX_TARBALL`].
    TooLarge,
    /// The tarball is not a release: why.
    Tarball(&'static str),
    /// Another build of this version is already installed.
    OtherBuild(Version),
    /// The release is not installed here.
    NotInstalled(Version),
    /// The release is already live.
    AlreadyLive(Version),
    /// A binary, share or `current` path that must be a link is a file or
    /// a directory, so the switch could not finish.
    NotLink(PathBuf),
    /// `current` dangles or leads outside the release tree, so the live
    /// release is unknown: the link.
    ForeignCurrent(PathBuf),
    /// An earlier upgrade did not finish: its marker remains.
    Interrupted {
        /// The release it started from, when the marker names one.
        from: Option<Version>,
        /// The marker.
        marker: PathBuf,
        /// The upgrade log, which holds the restore point.
        log: PathBuf,
    },
}

/// Why `upgrade` or `rollback` failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpgradeFail {
    /// Refused before anything changed.
    Refused(Refusal),
    /// A file or directory could not be read or written: which.
    Io(&'static str),
    /// `fstp-admin backup` failed, so nothing was switched: its status.
    Backup(Option<i32>),
    /// The stop child failed or could not start.
    Stop(Option<i32>),
    /// After the stop, systemd still reports these services as running,
    /// or could not report them (empty).
    StillRunning(Vec<String>),
    /// The services stopped, but the restore point could not be written
    /// to this upgrade log, so nothing was switched.
    NoRestorePoint(PathBuf),
    /// Setup or the health check of the new release failed and the host
    /// switched back.
    RolledBack {
        /// The release that failed.
        failed: Version,
        /// The release the host runs again.
        to: Version,
        /// When the upgrade started, for `fstp-admin restore --to`.
        restore_point: String,
        /// The exit status of the previous release's setup.
        setup: Option<i32>,
    },
    /// The new release failed and there is no earlier release to go back
    /// to.
    NoRollback {
        /// The release that failed.
        failed: Version,
        /// When the upgrade started.
        restore_point: String,
    },
    /// `fstp-admin setup` of a rolled-back-to release failed: its status.
    Setup(Option<i32>),
    /// The new release failed, and switching back to the previous one
    /// failed too: the services may be stopped.
    BackFailed {
        /// The release that failed.
        failed: Version,
        /// The release the host tried to go back to.
        to: Version,
        /// When the services stopped.
        restore_point: String,
    },
    /// The new release ships new migrations and failed: the host stays on
    /// it, since its migrations may have run.
    MigratedStays {
        /// The release that failed and stays live.
        failed: Version,
        /// The release before it.
        previous: Version,
        /// When the services stopped, for `fstp-admin restore --to`.
        restore_point: String,
    },
}

impl From<Refusal> for UpgradeFail {
    fn from(r: Refusal) -> UpgradeFail {
        UpgradeFail::Refused(r)
    }
}

impl UpgradeFail {
    /// The exit code: [`USAGE`] for a refusal that is the caller's to
    /// fix, [`FAILED`] for the rest.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            UpgradeFail::Refused(Refusal::Busy) => FAILED,
            UpgradeFail::Refused(_) => USAGE,
            _ => FAILED,
        }
    }
}

fn report_refusal(r: &Refusal) {
    let nothing = "Nothing was changed.";
    match r {
        Refusal::BackupTool(path) => err(&[
            Part::T("Link the saved fstp-backup executable at "),
            Part::P(path),
            Part::T(
                ". Keep it in a root-owned directory that the postgres user can traverse, so PostgreSQL can archive WAL and upgrade can take a backup. Then retry.",
            ),
        ]),
        Refusal::NoDatabaseAccount => err(&[Part::T(
            "Cannot resolve the PostgreSQL service account. Check that the postgres user exists and that id can read its groups.",
        )]),
        Refusal::NotRoot => err(&[Part::T("Run this as root, for example with sudo.")]),
        Refusal::NotSystemd => err(&[Part::T(
            "upgrade is for a host whose services run under systemd.",
        )]),
        Refusal::NeedsConfig => err(&[Part::T(
            "Existing FSTP installation. Supply its configuration with --config before upgrading.",
        )]),
        Refusal::Busy => err(&[Part::T(
            "Another upgrade or rollback is running. Wait for it, then try again.",
        )]),
        Refusal::Digest => err(&[Part::T(
            "The tarball does not match its SHA-256. Nothing was changed. Fetch it again from the release.",
        )]),
        Refusal::TooLarge => err(&[
            Part::T("The tarball is larger than 1 GiB. "),
            Part::T(nothing),
        ]),
        Refusal::Tarball(why) => err(&[
            Part::T("The tarball is not a release: it "),
            Part::T(why),
            Part::T(". "),
            Part::T(nothing),
        ]),
        Refusal::OtherBuild(v) => err(&[
            Part::T("Another build of "),
            Part::Name(v.as_str()),
            Part::T(" is already installed. Give the new build a new version. "),
            Part::T(nothing),
        ]),
        Refusal::NotInstalled(v) => err(&[
            Part::T("Release "),
            Part::Name(v.as_str()),
            Part::T(" is not installed here. fstp-admin releases lists them."),
        ]),
        Refusal::AlreadyLive(v) => err(&[
            Part::T("Release "),
            Part::Name(v.as_str()),
            Part::T(" is already live."),
        ]),
        Refusal::NotLink(p) => err(&[
            Part::P(p),
            Part::T(
                " is a file or a directory, not a link into /opt/fstp/current. Move it aside, then run this again. ",
            ),
            Part::T(nothing),
        ]),
        Refusal::ForeignCurrent(link) => err(&[
            Part::P(link),
            Part::T(
                " does not lead to a release under /opt/fstp/releases, so the live release is unknown. Point it at the release that runs, then run this again. ",
            ),
            Part::T(nothing),
        ]),
        Refusal::Interrupted { from, marker, log } => {
            err(&[
                Part::T("An earlier upgrade from "),
                Part::Name(from.as_ref().map_or("an unknown release", Version::as_str)),
                Part::T(" did not finish. "),
                Part::T(nothing),
            ]);
            err(&[Part::T(
                "1. Check the live release with fstp-admin releases and the services with fstp-admin status.",
            )]);
            err(&[
                Part::T("2. Read the lines after the last upgrade-begin in "),
                Part::P(log),
                Part::T(
                    ". An upgrade-start line there gives the restore-point, when the services stopped. Without one, no setup ran.",
                ),
            ]);
            err(&[Part::T(
                "3. As needed, run fstp-admin restore --to <that time>, then fstp-admin rollback <version>.",
            )]);
            err(&[
                Part::T("4. When the host is as it should be, run sudo rm "),
                Part::P(marker),
                Part::T(" and upgrade again."),
            ]);
        }
    }
}

/// Tells the operator what failed and what to do.
pub fn report(f: &UpgradeFail) {
    match f {
        UpgradeFail::Refused(r) => report_refusal(r),
        UpgradeFail::Io(what) => {
            err(&[
                Part::T("Could not read or write "),
                Part::T(what),
                Part::T(
                    ". Check the disk and the permissions. The upgrade log is under the state directory: admin/upgrades.log.",
                ),
            ]);
        }
        UpgradeFail::Stop(code) => {
            match code {
                Some(c) => err(&[
                    Part::T("fstp-admin stop failed with status "),
                    Part::N(u64::from(c.unsigned_abs())),
                ]),
                None => err(&[Part::T("fstp-admin stop did not start or was killed.")]),
            }
            err(&[Part::T(
                "Check the services with fstp-admin status before retrying.",
            )]);
        }
        UpgradeFail::StillRunning(units) => {
            if units.is_empty() {
                err(&[Part::T(
                    "systemctl could not confirm that the services stopped, so nothing was switched.",
                )]);
            } else {
                err(&[
                    Part::T("These services still run after the stop, so nothing was switched: "),
                    Part::Name(&units.join(" ")),
                ]);
            }
            err(&[Part::T(
                "Stop them with systemctl stop, check fstp-admin status, then retry.",
            )]);
        }
        UpgradeFail::NoRestorePoint(log) => {
            err(&[
                Part::T("The services stopped, but the restore point could not be written to "),
                Part::P(log),
                Part::T(", so nothing was switched."),
            ]);
            err(&[Part::T(
                "Check the disk and the permissions, start the services again with fstp-admin setup, then retry.",
            )]);
        }
        UpgradeFail::Backup(code) => {
            let then =
                ", so nothing was switched. Fix the backup first: fstp-admin status shows it.";
            match code {
                Some(c) => err(&[
                    Part::T("fstp-admin backup failed with status "),
                    Part::N(u64::from(c.unsigned_abs())),
                    Part::T(then),
                ]),
                None => err(&[
                    Part::T("fstp-admin backup did not start or was killed"),
                    Part::T(then),
                ]),
            }
        }
        UpgradeFail::RolledBack {
            failed,
            to,
            restore_point,
            setup,
        } => {
            err(&[
                Part::T("Release "),
                Part::Name(failed.as_str()),
                Part::T(" failed. The host switched back to "),
                Part::Name(to.as_str()),
                Part::T(if *setup == Some(0) {
                    ", and its setup passed."
                } else {
                    ", but its setup failed too: run fstp-admin status."
                }),
            ]);
            err(&[
                Part::T(
                    "If a migration of the failed release ran, the old release may refuse the database. Then run: fstp-admin restore --to ",
                ),
                Part::Name(restore_point),
            ]);
        }
        UpgradeFail::NoRollback {
            failed,
            restore_point,
        } => {
            err(&[
                Part::T("Release "),
                Part::Name(failed.as_str()),
                Part::T(
                    " failed, and there is no earlier release to switch back to. Run fstp-admin status. The time before the upgrade was ",
                ),
                Part::Name(restore_point),
            ]);
        }
        UpgradeFail::BackFailed {
            failed,
            to,
            restore_point,
        } => {
            err(&[
                Part::T("Release "),
                Part::Name(failed.as_str()),
                Part::T(" failed, and switching back to "),
                Part::Name(to.as_str()),
                Part::T(" failed too, so the services may be stopped. Run: fstp-admin rollback "),
                Part::Name(to.as_str()),
            ]);
            err(&[
                Part::T("The time before the upgrade was "),
                Part::Name(restore_point),
                Part::T(". The upgrade log is admin/upgrades.log."),
            ]);
        }
        UpgradeFail::MigratedStays {
            failed,
            previous,
            restore_point,
        } => {
            err(&[
                Part::T("Release "),
                Part::Name(failed.as_str()),
                Part::T(" failed. It ships new migrations, so it stays live: "),
                Part::Name(previous.as_str()),
                Part::T(
                    " must not run on a database that may be newer. fstp-admin status shows what failed.",
                ),
            ]);
            err(&[
                Part::T(
                    "Either fix forward with a newer release, or go back with: fstp-admin restore --to ",
                ),
                Part::Name(restore_point),
                Part::T(" and then fstp-admin rollback "),
                Part::Name(previous.as_str()),
            ]);
        }
        UpgradeFail::Setup(code) => {
            err(&[
                Part::T("fstp-admin setup failed with status "),
                Part::N(code.map_or(0, |c| u64::from(c.unsigned_abs()))),
                Part::T(". Run fstp-admin status, and see admin/logs/fstp-admin.log."),
            ]);
        }
    }
}

/// What `upgrade` asks of the host: running a release's `fstp-admin`,
/// and the time. Tests replace it.
pub trait Host {
    /// Runs `admin` with `args` and returns its exit status, or `None`
    /// when it did not start or died of a signal. With `quiet`, its
    /// output is dropped.
    fn admin(&mut self, admin: &Path, args: &[&str], quiet: bool) -> Option<i32>;
    /// The time in Unix seconds.
    fn now(&self) -> u64;
    /// Stops (`false`) or starts (`true`) the timers of `fstp-admin`.
    fn timers(&mut self, run: bool);
    /// Stops the services through systemd, without running any
    /// release's `fstp-admin`.
    fn stop_units(&mut self);
    /// The services systemd still reports as running, or `None` when
    /// it could not tell, which includes a unit list that does not read.
    fn active_units(&mut self) -> Option<Vec<String>>;
}

/// The real host: children get the same configuration file.
#[derive(Debug)]
pub struct System {
    /// The configuration file.
    pub config: PathBuf,
    /// The systemd unit directory.
    pub unit_dir: PathBuf,
}

impl Host for System {
    fn admin(&mut self, admin: &Path, args: &[&str], quiet: bool) -> Option<i32> {
        let mut cmd = Command::new(admin);
        cmd.arg("--config").arg(&self.config).args(args);
        cmd.stdin(Stdio::null());
        if quiet {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        cmd.status().ok().and_then(|s| s.code())
    }

    fn now(&self) -> u64 {
        u64::try_from(crate::pki::now()).unwrap_or(0)
    }

    fn timers(&mut self, run: bool) {
        // A stopped timer stays loaded while enabled, so the pattern
        // matches it.
        let _ = Command::new("systemctl")
            .arg(if run { "start" } else { "stop" })
            .arg("fstp-admin-*.timer")
            .stdin(Stdio::null())
            .status();
    }

    fn stop_units(&mut self) {
        // A unit list that does not read stops nothing, and the check
        // that follows reports it.
        if let Ok(units) = service_units(&self.unit_dir) {
            stop_units(&units);
        }
    }

    fn active_units(&mut self) -> Option<Vec<String>> {
        active_units(&service_units(&self.unit_dir).ok()?)
    }
}

/// The second custodian's machine: one unit, `fstp-keyd-custodian`, and
/// no configuration file. Its "setup" restarts the unit and its "status"
/// asks systemd whether it runs.
#[derive(Debug)]
pub struct Custodian;

impl Custodian {
    /// Whether this machine is a second custodian: its unit is installed
    /// and there is no configuration file.
    #[must_use]
    pub fn here(config: &Path) -> bool {
        !config.exists()
            && Path::new("/etc/systemd/system")
                .join(format!("{}.service", crate::custodian::CUSTODIAN_UNIT))
                .exists()
    }

    /// The places of a custodian machine: the default paths.
    #[must_use]
    pub fn places() -> Places {
        Places {
            root: PathBuf::from(ROOT),
            state: PathBuf::from("/var/lib/fstp"),
            bin: PathBuf::from("/usr/local/bin"),
            share: PathBuf::from("/usr/share/fstp"),
            log: PathBuf::from(ROOT).join("upgrades.log"),
            units: PathBuf::from("/etc/systemd/system"),
            tar: PathBuf::from(TAR),
            own_as_root: true,
        }
    }
}

impl Host for Custodian {
    fn admin(&mut self, _admin: &Path, args: &[&str], quiet: bool) -> Option<i32> {
        let unit = crate::custodian::CUSTODIAN_UNIT;
        let mut cmd = Command::new("systemctl");
        match args.first().copied() {
            Some("stop") => cmd.args(["stop", unit]),
            Some("setup") => cmd.args(["restart", unit]),
            Some("status") => cmd.args(["is-active", "--quiet", unit]),
            _ => return Some(i32::from(USAGE)),
        };
        cmd.stdin(Stdio::null());
        if quiet {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        cmd.status().ok().and_then(|s| s.code())
    }

    fn now(&self) -> u64 {
        u64::try_from(crate::pki::now()).unwrap_or(0)
    }

    fn timers(&mut self, _run: bool) {}

    fn stop_units(&mut self) {
        stop_units(&[format!("{}.service", crate::custodian::CUSTODIAN_UNIT)]);
    }

    fn active_units(&mut self) -> Option<Vec<String>> {
        active_units(&[format!("{}.service", crate::custodian::CUSTODIAN_UNIT)])
    }
}

/// The long-running services that `fstp-admin` wrote units for in
/// `dir`, of any release. Timer jobs are not among them. A missing
/// directory holds none.
///
/// # Errors
///
/// [`UpgradeFail::Io`] when the directory or a unit file of fstp does
/// not read, so no service goes unchecked.
fn service_units(dir: &Path) -> Result<Vec<String>, UpgradeFail> {
    let fail = |_| UpgradeFail::Io("the systemd unit directory");
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(fail(e)),
    };
    let mut units = Vec::new();
    for e in rd {
        let e = e.map_err(fail)?;
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("fstp") || !name.ends_with(".service") {
            continue;
        }
        let mut text = String::new();
        File::open(e.path())
            .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
            .map_err(fail)?;
        if text.starts_with("# Written by fstp-admin") && !text.contains("Type=oneshot") {
            units.push(name);
        }
    }
    units.sort();
    Ok(units)
}

/// Asks systemd to stop `units` in one job, which follows their order.
/// Whether they stopped is for [`active_units`] to say.
fn stop_units(units: &[String]) {
    if units.is_empty() {
        return;
    }
    let _ = Command::new("systemctl")
        .arg("stop")
        .args(units)
        .stdin(Stdio::null())
        .status();
}

/// The units of `units` that systemd reports in a state other than
/// inactive or failed, or `None` when systemctl did not answer.
fn active_units(units: &[String]) -> Option<Vec<String>> {
    let mut running = Vec::new();
    for u in units {
        let out = Command::new("systemctl")
            .args(["show", "--property=ActiveState", "--value", u])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        let state = String::from_utf8_lossy(&out.stdout);
        if !crate::svc::stopped_state(state.trim()) {
            running.push(u.clone());
        }
    }
    Some(running)
}

/// Upgrades a second custodian's machine to `tarball`. Returns the exit
/// code.
#[must_use]
pub fn upgrade_custodian(tarball: &Path, digest: Digest) -> u8 {
    if !is_root() {
        report(&Refusal::NotRoot.into());
        return USAGE;
    }
    let req = Request {
        tarball: tarball.to_owned(),
        sha256: digest,
        backups: false,
        archiver: None,
        databases: false,
    };
    finish(upgrade(&Custodian::places(), &mut Custodian, &req).map(|_| ()))
}

/// Whether this process runs as root, as `setup` checks it.
#[must_use]
pub fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout == b"0\n")
}

/// Holds the lock of `places` until dropped. A forked child keeps the
/// lock until it runs its program, so a lock just released can look held
/// for a moment: it is tried for half a second.
///
/// # Errors
///
/// [`Refusal::Busy`] when another process holds it.
pub fn lock(places: &Places) -> Result<File, UpgradeFail> {
    fs::create_dir_all(&places.root).map_err(|_| UpgradeFail::Io("the releases directory"))?;
    let f = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(places.root.join(".lock"))
        .map_err(|_| UpgradeFail::Io("the lock file"))?;
    for _ in 0..20 {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(fs::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(fs::TryLockError::Error(_)) => return Err(UpgradeFail::Io("the lock file")),
        }
    }
    Err(Refusal::Busy.into())
}

/// Appends `line` to the upgrade log, best effort.
fn log(places: &Places, now: u64, line: &str) {
    let _ = record(places, now, line);
}

/// Appends `line` to the upgrade log and synchronizes the file and its
/// directory, so the line survives a power cut.
fn record(places: &Places, now: u64, line: &str) -> std::io::Result<()> {
    let dir = places
        .log
        .parent()
        .ok_or_else(|| std::io::Error::other("the upgrade log has no directory"))?;
    fs::create_dir_all(dir)?;
    let mut f = File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&places.log)?;
    writeln!(f, "{} {line}", crate::pitr::format_time(now))?;
    f.sync_all()?;
    File::open(dir)?.sync_all()
}

/// Copies `from` into `places.incoming()` and checks its SHA-256 on the
/// way, so the bytes checked are the bytes unpacked. Returns the copy.
///
/// # Errors
///
/// [`Refusal::Digest`], [`Refusal::TooLarge`], or [`UpgradeFail::Io`].
pub fn ingest(places: &Places, from: &Path, want: Digest) -> Result<PathBuf, UpgradeFail> {
    let dir = places.incoming();
    fs::create_dir_all(&dir).map_err(|_| UpgradeFail::Io("the incoming directory"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| UpgradeFail::Io("the incoming directory"))?;
    let dest = dir.join(format!("upload-{}.tar.gz", std::process::id()));
    let _ = fs::remove_file(&dest);
    let mut src = File::open(from).map_err(|_| UpgradeFail::Io("the tarball"))?;
    if !src
        .metadata()
        .map_err(|_| UpgradeFail::Io("the tarball"))?
        .is_file()
    {
        return Err(Refusal::Tarball("is not a regular file").into());
    }
    let mut copy = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dest)
        .map_err(|_| UpgradeFail::Io("the incoming copy"))?;
    let result = copy_hashing(&mut src, &mut copy, want);
    drop(copy);
    if result.is_err() {
        let _ = fs::remove_file(&dest);
    }
    result.map(|()| dest)
}

fn copy_hashing(src: &mut File, dest: &mut File, want: Digest) -> Result<(), UpgradeFail> {
    let mut h = fstp_crypto::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total: u64 = 0;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|_| UpgradeFail::Io("the tarball"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > MAX_TARBALL {
            return Err(Refusal::TooLarge.into());
        }
        let chunk = buf.get(..n).unwrap_or_default();
        h.update(chunk);
        dest.write_all(chunk)
            .map_err(|_| UpgradeFail::Io("the incoming copy"))?;
    }
    dest.sync_all()
        .map_err(|_| UpgradeFail::Io("the incoming copy"))?;
    if fstp_crypto::constant_time_eq(&h.finish(), &want.0) {
        Ok(())
    } else {
        Err(Refusal::Digest.into())
    }
}

/// Unpacks `tarball` into a fresh directory under `releases/`, checks it
/// ([`check_tree`]) and returns its version and top directory.
///
/// # Errors
///
/// [`Refusal::Tarball`] for anything that is not a release.
pub fn unpack(places: &Places, tarball: &Path) -> Result<(Version, PathBuf), UpgradeFail> {
    let releases = places.releases();
    fs::create_dir_all(&releases).map_err(|_| UpgradeFail::Io("the releases directory"))?;
    let tmp = releases.join(format!(".unpack-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir(&tmp).map_err(|_| UpgradeFail::Io("the unpack directory"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700))
        .map_err(|_| UpgradeFail::Io("the unpack directory"))?;
    // A `./` entry sets the mode of the directory tar unpacks into, so
    // that is never the 0700 directory that keeps other users out.
    let into = tmp.join("x");
    fs::create_dir(&into).map_err(|_| UpgradeFail::Io("the unpack directory"))?;
    let ok = Command::new(&places.tar)
        .arg("-x")
        .arg("-z")
        .arg("--no-same-owner")
        .arg("--no-same-permissions")
        .arg("-f")
        .arg(tarball)
        .arg("-C")
        .arg(&into)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let checked = if ok {
        check_tree(&into, places.own_as_root)
    } else {
        Err(Refusal::Tarball("does not unpack").into())
    };
    if checked.is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }
    checked
}

/// Checks an unpacked tarball in `dir`: one top directory
/// `fstp-<version>`, only plain files and directories, `VERSION` naming
/// the version, every binary and every share directory. It sets every
/// directory to 0755 and every file to 0755 or 0644, so no set-id bit and
/// no group or other write survives, and with `as_root` makes them
/// root's.
///
/// # Errors
///
/// [`Refusal::Tarball`] with the first problem found.
pub fn check_tree(dir: &Path, as_root: bool) -> Result<(Version, PathBuf), UpgradeFail> {
    let mut entries = fs::read_dir(dir).map_err(|_| UpgradeFail::Io("the unpack directory"))?;
    let first = entries
        .next()
        .ok_or(Refusal::Tarball("is empty"))?
        .map_err(|_| UpgradeFail::Io("the unpack directory"))?;
    if entries.next().is_some() {
        return Err(Refusal::Tarball("holds more than one top directory").into());
    }
    let name = first.file_name();
    let version = name
        .to_str()
        .and_then(|n| n.strip_prefix("fstp-"))
        .and_then(Version::parse)
        .ok_or(Refusal::Tarball(
            "does not hold one directory fstp-<version>",
        ))?;
    let top = first.path();
    let mut count = 0usize;
    walk(&top, 0, &mut count, as_root)?;
    let text = read_small(&top.join("VERSION")).ok_or(Refusal::Tarball("lacks VERSION"))?;
    if text.lines().next() != Some(version.as_str()) {
        return Err(Refusal::Tarball("has a VERSION that names another version").into());
    }
    for b in BINARIES {
        let m = fs::symlink_metadata(top.join("bin").join(b))
            .map_err(|_| Refusal::Tarball("lacks a binary"))?;
        if !m.is_file() || m.mode() & 0o100 == 0 {
            return Err(Refusal::Tarball("lacks a binary").into());
        }
    }
    for d in SHARE_DIRS {
        if !top.join("share/fstp").join(d).is_dir() {
            return Err(Refusal::Tarball("lacks a share directory").into());
        }
    }
    Ok((version, top))
}

fn walk(path: &Path, depth: usize, count: &mut usize, as_root: bool) -> Result<(), UpgradeFail> {
    if depth > MAX_DEPTH {
        return Err(Refusal::Tarball("nests too deep").into());
    }
    *count = count.saturating_add(1);
    if *count > MAX_ENTRIES {
        return Err(Refusal::Tarball("holds too many files").into());
    }
    let m = fs::symlink_metadata(path).map_err(|_| UpgradeFail::Io("an unpacked file"))?;
    let ft = m.file_type();
    let mode = if ft.is_symlink() {
        return Err(Refusal::Tarball("holds a link").into());
    } else if ft.is_dir() {
        0o755
    } else if ft.is_file() {
        if m.nlink() > 1 {
            return Err(Refusal::Tarball("holds a hard link").into());
        }
        if m.mode() & 0o111 == 0 { 0o644 } else { 0o755 }
    } else {
        return Err(Refusal::Tarball("holds a special file").into());
    };
    if as_root {
        std::os::unix::fs::lchown(path, Some(0), Some(0))
            .map_err(|_| UpgradeFail::Io("an unpacked file"))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|_| UpgradeFail::Io("an unpacked file"))?;
    if ft.is_dir() {
        let children = fs::read_dir(path).map_err(|_| UpgradeFail::Io("an unpacked directory"))?;
        for c in children {
            let c = c.map_err(|_| UpgradeFail::Io("an unpacked directory"))?;
            walk(&c.path(), depth.saturating_add(1), count, as_root)?;
        }
    }
    Ok(())
}

fn read_small(path: &Path) -> Option<String> {
    let mut s = String::new();
    File::open(path)
        .ok()?
        .take(4096)
        .read_to_string(&mut s)
        .ok()?;
    Some(s)
}

/// Whether the trees under `a` and `b` hold the same names, kinds,
/// permission bits and file bytes. A link or special file in either is a
/// difference. Both were checked by [`check_tree`], so the walk keeps to
/// its depth and entry limits, and a deeper or larger tree differs.
fn same_tree(a: &Path, b: &Path) -> std::io::Result<bool> {
    let mut count = 0;
    same_entry(a, b, 0, &mut count)
}

fn same_entry(a: &Path, b: &Path, depth: usize, count: &mut usize) -> std::io::Result<bool> {
    *count = count.saturating_add(1);
    if depth > MAX_DEPTH || *count > MAX_ENTRIES {
        return Ok(false);
    }
    let (ma, mb) = (fs::symlink_metadata(a)?, fs::symlink_metadata(b)?);
    // Every permission bit, set-id and sticky included.
    if ma.mode() & 0o7777 != mb.mode() & 0o7777 {
        return Ok(false);
    }
    let (ta, tb) = (ma.file_type(), mb.file_type());
    if ta.is_dir() && tb.is_dir() {
        let names = |dir: &Path| -> std::io::Result<Vec<std::ffi::OsString>> {
            let mut n = fs::read_dir(dir)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
            n.sort();
            Ok(n)
        };
        let (na, nb) = (names(a)?, names(b)?);
        if na != nb {
            return Ok(false);
        }
        for n in &na {
            if !same_entry(&a.join(n), &b.join(n), depth.saturating_add(1), count)? {
                return Ok(false);
            }
        }
        Ok(true)
    } else if ta.is_file() && tb.is_file() {
        if ma.len() != mb.len() {
            return Ok(false);
        }
        same_bytes(&mut File::open(a)?, &mut File::open(b)?)
    } else {
        Ok(false)
    }
}

/// Whether `a` and `b` read the same bytes, 64 KiB at a time. A read
/// that fails is an error, not a difference.
fn same_bytes(a: &mut File, b: &mut File) -> std::io::Result<bool> {
    let mut ba = vec![0u8; 1 << 16];
    let mut bb = vec![0u8; 1 << 16];
    loop {
        let n = a.read(&mut ba)?;
        let (Some(chunk_a), Some(chunk_b)) = (ba.get(..n), bb.get_mut(..n)) else {
            return Ok(false);
        };
        if n == 0 {
            return Ok(b.read(&mut bb)? == 0);
        }
        match b.read_exact(chunk_b) {
            // `b` ends first: it changed since its length was read.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
            Ok(()) if chunk_a != chunk_b => return Ok(false),
            Ok(()) => {}
        }
    }
}

/// Moves the checked top directory `top` to `releases/<version>`. When
/// that release is already installed with the same files, the installed
/// one stays. Removes the unpack directory either way.
///
/// # Errors
///
/// [`Refusal::OtherBuild`] when the installed files differ, or
/// [`UpgradeFail::Io`] when they cannot be read.
pub fn install(places: &Places, v: &Version, top: &Path) -> Result<(), UpgradeFail> {
    let dest = places.release(v);
    let tmp = unpack_dir(top);
    let result = if dest.exists() {
        // `VERSION` holds only the tag and the commit, so the files decide.
        match same_tree(&dest, top) {
            Ok(true) => {
                out(&[
                    Part::T("  skipped  "),
                    Part::Name(v.as_str()),
                    Part::T(" is already unpacked, the same build"),
                ]);
                Ok(())
            }
            Ok(false) => Err(Refusal::OtherBuild(v.clone()).into()),
            Err(_) => Err(UpgradeFail::Io("the installed release")),
        }
    } else {
        fs::rename(top, &dest).map_err(|_| UpgradeFail::Io("the release directory"))
    };
    if let Some(t) = tmp {
        let _ = fs::remove_dir_all(t);
    }
    if result.is_ok() {
        // `installed` and `prune` order releases by this time.
        if let Ok(f) = File::open(&dest) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }
    result
}

/// The `.unpack-<pid>` directory that holds an unpacked top directory.
fn unpack_dir(top: &Path) -> Option<PathBuf> {
    top.parent()?.parent().map(Path::to_owned)
}

/// The live release: the name `current` links to.
#[must_use]
pub fn live(places: &Places) -> Option<Version> {
    let target = fs::read_link(places.current()).ok()?;
    Version::parse(target.file_name()?.to_str()?)
}

/// The installed releases, newest install first.
#[must_use]
pub fn installed(places: &Places) -> Vec<Version> {
    let Ok(rd) = fs::read_dir(places.releases()) else {
        return Vec::new();
    };
    let mut found: Vec<(std::time::SystemTime, Version)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let v = Version::parse(e.file_name().to_str()?)?;
            let m = fs::symlink_metadata(e.path()).ok()?;
            m.is_dir().then_some(())?;
            Some((m.modified().ok()?, v))
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    found.into_iter().map(|(_, v)| v).collect()
}

/// Replaces `path` with a link to `to`, through a temporary link and a
/// rename, so `path` always names something. A link that already points
/// there stays.
fn link(path: &Path, to: &Path) -> Result<(), UpgradeFail> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if !m.file_type().is_symlink() {
            return Err(UpgradeFail::Io("a binary or share path that is not a link"));
        }
        if fs::read_link(path).is_ok_and(|t| t == to) {
            return Ok(());
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".fstp-new");
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    symlink(to, &tmp).map_err(|_| UpgradeFail::Io("a link"))?;
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        UpgradeFail::Io("a link")
    })
}

/// Points the binary and share links at `current`, then `current` at
/// release `v`. A switch cut short leaves `current` as it was, and a
/// retry finds the links it made.
///
/// # Errors
///
/// [`Refusal::NotInstalled`] for a missing or incomplete release, or
/// [`UpgradeFail::Io`].
pub fn switch(places: &Places, v: &Version) -> Result<(), UpgradeFail> {
    let target = places.release(v);
    if !target.join("bin").is_dir() || !target.join("share/fstp").is_dir() {
        return Err(Refusal::NotInstalled(v.clone()).into());
    }
    let current = places.current();
    fs::create_dir_all(&places.bin).map_err(|_| UpgradeFail::Io("the binary directory"))?;
    for b in BINARIES {
        if target.join("bin").join(b).is_file() {
            link(&places.bin.join(b), &current.join("bin").join(b))?;
        }
    }
    link(&places.share, &current.join("share/fstp"))?;
    link(&current, &target)
}

/// Stops the services through systemd, switches to `v`, and runs `v`'s
/// `fstp-admin setup`. Returns setup's status. The stop does not run the
/// live `fstp-admin`, which may be the release that failed.
fn activate(places: &Places, host: &mut dyn Host, v: &Version) -> Result<Option<i32>, UpgradeFail> {
    out(&[Part::T("  stopping the services")]);
    host.stop_units();
    stopped(host)?;
    switch_and_setup(places, host, v)
}

/// Runs the stop of `admin`, then checks with systemd that every service
/// stopped, since an older `fstp-admin` may report a failed stop as done.
fn stop(admin: &Path, host: &mut dyn Host) -> Result<(), UpgradeFail> {
    out(&[Part::T("  stopping the services")]);
    match host.admin(admin, &["stop"], false) {
        Some(0) => stopped(host),
        code => Err(UpgradeFail::Stop(code)),
    }
}

fn stopped(host: &mut dyn Host) -> Result<(), UpgradeFail> {
    match host.active_units() {
        Some(running) if running.is_empty() => Ok(()),
        running => Err(UpgradeFail::StillRunning(running.unwrap_or_default())),
    }
}

fn switch_and_setup(
    places: &Places,
    host: &mut dyn Host,
    v: &Version,
) -> Result<Option<i32>, UpgradeFail> {
    let admin = places.admin();
    switch(places, v)?;
    out(&[
        Part::T("  switched to "),
        Part::Name(v.as_str()),
        Part::T("; running its setup"),
    ]);
    Ok(host.admin(&admin, &["setup"], false))
}

/// Removes releases beyond the [`KEEP`] newest installs, never one in
/// `keep`.
pub fn prune(places: &Places, keep: &[&Version]) {
    for v in installed(places).iter().skip(KEEP) {
        if keep.contains(&v) {
            continue;
        }
        if fs::remove_dir_all(places.release(v)).is_ok() {
            out(&[Part::T("  removed  old release "), Part::Name(v.as_str())]);
        }
    }
}

/// Refuses a switch to `v` that could not finish: `current`, a binary
/// path `v` ships, or the share path is a file or a directory instead of
/// a link or nothing. It runs before the services stop, so a hot-fix
/// copied over a link never leaves them stopped.
///
/// # Errors
///
/// [`Refusal::NotLink`] naming the path.
pub fn preflight(places: &Places, v: &Version) -> Result<(), UpgradeFail> {
    let mut paths = vec![places.current(), places.share.clone()];
    for b in BINARIES {
        if places.release(v).join("bin").join(b).is_file() {
            paths.push(places.bin.join(b));
        }
    }
    for p in paths {
        if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink()) {
            return Err(Refusal::NotLink(p).into());
        }
    }
    Ok(())
}

/// The marker of an upgrade under way: the release it started from.
fn marker(places: &Places) -> PathBuf {
    places.root.join("upgrade-from")
}

/// Writes the marker: the release the upgrade starts from, or `none`.
/// The rename is synchronized, so the marker survives a power cut.
fn mark(places: &Places, from: Option<&Version>) -> Result<(), UpgradeFail> {
    let text = format!("{}\n", from.map_or("none", Version::as_str));
    crate::state::write_atomic(&marker(places), text.as_bytes(), 0o644)
        .and_then(|()| File::open(&places.root)?.sync_all())
        .map_err(|_| UpgradeFail::Io("the upgrade marker"))
}

/// Removes the marker.
fn unmark(places: &Places) -> Result<(), UpgradeFail> {
    match fs::remove_file(marker(places)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(UpgradeFail::Io("the upgrade marker"))
        }
        _ => Ok(()),
    }
}

/// Refuses to start while the marker of an earlier upgrade remains: that
/// upgrade stopped part way, and the operator checks the host first.
fn refuse_if_interrupted(places: &Places) -> Result<(), UpgradeFail> {
    let path = marker(places);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(UpgradeFail::Io("the upgrade marker")),
        Ok(_) => Err(Refusal::Interrupted {
            from: read_small(&path).and_then(|t| Version::parse(t.trim())),
            marker: path,
            log: places.log.clone(),
        }
        .into()),
    }
}

/// Removes the unpack directories and tarball copies of upgrades that
/// were killed. Each is named after its process, so those of a process
/// that still runs stay.
fn sweep(places: &Places) {
    let stale = |name: &str| {
        let stem = name.strip_suffix(".tar.gz").unwrap_or(name);
        let pid = stem.rsplit('-').next().unwrap_or("");
        !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
            && pid != std::process::id().to_string()
            && !Path::new("/proc").join(pid).exists()
    };
    if let Ok(rd) = fs::read_dir(places.releases()) {
        for e in rd.filter_map(Result::ok) {
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".unpack-") && stale(n))
            {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    if let Ok(rd) = fs::read_dir(places.incoming()) {
        for e in rd.filter_map(Result::ok) {
            if e.file_name().to_str().is_some_and(stale) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// A Unix account: its user id and every group id it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The user id.
    pub uid: u32,
    /// The group ids.
    pub gids: Vec<u32>,
}

impl Account {
    /// The account `name`, as `id` reports it.
    #[must_use]
    pub fn of(name: &str) -> Option<Account> {
        let ids = |flag: &str| -> Option<Vec<u32>> {
            let out = Command::new("id")
                .arg(flag)
                .arg(name)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())?;
            std::str::from_utf8(&out.stdout)
                .ok()?
                .split_whitespace()
                .map(|n| n.parse().ok())
                .collect()
        };
        Some(Account {
            uid: *ids("-u")?.first()?,
            gids: ids("-G")?,
        })
    }

    /// Whether the mode bits of `m` grant this account `bit` (4 read,
    /// 2 write, 1 execute or search).
    fn granted(&self, m: &fs::Metadata, bit: u32) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let shift = if m.uid() == self.uid {
            6
        } else if self.gids.contains(&m.gid()) {
            3
        } else {
            0
        };
        m.mode() >> shift & bit != 0
    }

    /// Whether this account can run `path`: the file it names is a
    /// regular file it may execute, and it may search every directory
    /// on the way to the link and to the file. Access control lists are
    /// not read.
    #[must_use]
    pub fn may_run(&self, path: &Path) -> bool {
        let Ok(real) = fs::canonicalize(path) else {
            return false;
        };
        let searchable = |p: &Path| {
            p.ancestors()
                .skip(1)
                .all(|d| fs::metadata(d).is_ok_and(|m| m.is_dir() && self.granted(&m, 1)))
        };
        fs::metadata(&real).is_ok_and(|m| m.is_file() && self.granted(&m, 1))
            && searchable(path)
            && searchable(&real)
    }
}

/// What an upgrade needs besides the places and the host.
#[derive(Clone, Debug)]
pub struct Request {
    /// The tarball.
    pub tarball: PathBuf,
    /// Its SHA-256.
    pub sha256: Digest,
    /// Whether the configuration has a backup section.
    pub backups: bool,
    /// The account PostgreSQL archives WAL as, which must be able to
    /// run `fstp-backup`. `None` skips that check.
    pub archiver: Option<Account>,
    /// Whether the host keeps the databases. A second custodian's machine
    /// does not, so new migrations do not matter there.
    pub databases: bool,
}

fn stage(places: &Places, tarball: &Path, digest: Digest) -> Result<Version, UpgradeFail> {
    sweep(places);
    let copy = ingest(places, tarball, digest)?;
    let unpacked = unpack(places, &copy);
    let _ = fs::remove_file(&copy);
    let (v, top) = unpacked?;
    install(places, &v, &top)?;
    out(&[Part::T("  done     unpacked "), Part::Name(v.as_str())]);
    Ok(v)
}

/// Whether `current` is absent, or links to a release installed under
/// `places`. A dangling link, or one that leads elsewhere, is neither.
fn links_a_release(places: &Places) -> bool {
    let current = places.current();
    match fs::read_link(&current) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(target) => live(places).is_some_and(|v| {
            let dir = places.release(&v);
            target == dir && fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
        }),
    }
}

/// Places a first release before the operator runs interactive setup.
pub(crate) fn first_install(places: &Places, tarball: &Path, digest: Digest) -> u8 {
    finish((|| {
        if places.own_as_root && !is_root() {
            return Err(Refusal::NotRoot.into());
        }
        let _lock = lock(places)?;
        refuse_if_interrupted(places)?;
        // Services or state mean an installed host whose configuration
        // is elsewhere. A link to an installed release without them is an
        // earlier first install, which may have stopped short: it is
        // repeated. Any other `current` is not ours to replace.
        if places.has_state()?
            || !service_units(&places.units)?.is_empty()
            || !links_a_release(places)
        {
            return Err(Refusal::NeedsConfig.into());
        }
        let v = stage(places, tarball, digest)?;
        preflight(places, &v)?;
        switch(places, &v)?;
        out(&[Part::T(
            "Release installed. Run sudo fstp-admin setup next.",
        )]);
        Ok(())
    })())
}

/// Installs and switches to the release in `req.tarball`. Returns the
/// version that is now live.
///
/// # Errors
///
/// [`UpgradeFail`]; [`UpgradeFail::RolledBack`] when the host went back.
pub fn upgrade(
    places: &Places,
    host: &mut dyn Host,
    req: &Request,
) -> Result<Version, UpgradeFail> {
    let _lock = lock(places)?;
    // An earlier upgrade that did not finish left its marker. Its host
    // may be stopped, switched or migrated, so the operator checks it.
    refuse_if_interrupted(places)?;
    // `live` reads only the link's last name. A failure goes back to
    // that release, so it must be the installed one the link leads to.
    if !links_a_release(places) {
        return Err(Refusal::ForeignCurrent(places.current()).into());
    }
    let v = stage(places, &req.tarball, req.sha256)?;

    let prev = live(places);
    preflight(places, &v)?;
    if let Some(p) = &prev {
        preflight(places, p)?;
    }
    let admin = if places
        .admin()
        .try_exists()
        .map_err(|_| UpgradeFail::Io("the admin link"))?
    {
        Some(places.admin())
    } else if prev.is_some() || !req.databases || places.has_state()? {
        let tool = places.bin.join("fstp-backup");
        if req.backups
            && (!tool.is_file() || req.archiver.as_ref().is_some_and(|a| !a.may_run(&tool)))
        {
            return Err(Refusal::BackupTool(tool).into());
        }
        Some(places.release(&v).join("bin/fstp-admin"))
    } else {
        None
    };
    let before = admin
        .as_ref()
        .and_then(|bin| host.admin(bin, &["status"], true));
    out(&[
        Part::T("  live release "),
        Part::Name(prev.as_ref().map_or("none", Version::as_str)),
        Part::T(if before == Some(0) {
            ", healthy before the upgrade"
        } else {
            ", not healthy before the upgrade"
        }),
    ]);
    if let Some(bin) = admin.as_ref().filter(|_| req.backups) {
        out(&[Part::T("  taking a backup first")]);
        match host.admin(bin, &["backup"], false) {
            Some(0) => {}
            code => return Err(UpgradeFail::Backup(code)),
        }
    } else if req.backups {
        out(&[Part::T(
            "  nothing is installed yet, so there is no database to back up",
        )]);
    } else {
        out(&[Part::T(
            "  no backup section in the configuration: upgrading without a backup first",
        )]);
    }
    // The begin record ties the restore point that follows to this
    // attempt. Without it on disk, nothing stops.
    record(
        places,
        host.now(),
        &format!(
            "upgrade-begin {} from={}",
            v.as_str(),
            prev.as_ref().map_or("none", Version::as_str)
        ),
    )
    .map_err(|_| UpgradeFail::Io("the upgrade log"))?;
    mark(places, prev.as_ref())?;
    // The timers run the linked fstp-admin, which is about to move.
    host.timers(false);
    let r = switch_over(
        places,
        host,
        &v,
        prev.as_ref(),
        before,
        req.databases,
        admin.as_deref(),
    );
    // After a failure the services may be stopped, switched or migrated,
    // so the marker stays for the operator unless the host is known good.
    if settled(&r) {
        let _ = unmark(places);
    }
    host.timers(true);
    if r.is_err() && !settled(&r) {
        err(&[
            Part::P(&marker(places)),
            Part::T(
                " stays, so the next upgrade waits until the host is checked. Run fstp-admin upgrade again for the steps.",
            ),
        ]);
    }
    r?;
    let mut keep = vec![&v];
    keep.extend(prev.as_ref());
    prune(places, &keep);
    out(&[
        Part::T("  done     "),
        Part::Name(v.as_str()),
        Part::T(" is live"),
    ]);
    Ok(v)
}

/// Whether a switch-over ended with the host known good: the new release
/// is live and healthy, or the previous one is back and its setup passed.
const fn settled(r: &Result<(), UpgradeFail>) -> bool {
    matches!(
        r,
        Ok(()) | Err(UpgradeFail::RolledBack { setup: Some(0), .. })
    )
}

/// Whether release `to` ships a migration file that release `from` does
/// not, or `from` is unknown: then its setup changes the databases, and
/// the previous release's code must not run on them again.
#[must_use]
pub fn adds_migrations(places: &Places, from: Option<&Version>, to: &Version) -> bool {
    let Some(from) = from else {
        return true;
    };
    let names = |v: &Version| -> Vec<String> {
        let mut out = Vec::new();
        for set in ["app", "vault"] {
            let dir = places.release(v).join("share/fstp/migrations").join(set);
            if let Ok(rd) = fs::read_dir(dir) {
                out.extend(
                    rd.filter_map(Result::ok)
                        .filter_map(|e| e.file_name().to_str().map(|n| format!("{set}/{n}")))
                        .filter(|n| n.ends_with(".sql")),
                );
            }
        }
        out
    };
    let old = names(from);
    names(to).iter().any(|n| !old.contains(n))
}

/// Stops the services, switches to `v`, runs its setup and status, and
/// on failure goes back to `prev` when that is safe.
fn switch_over(
    places: &Places,
    host: &mut dyn Host,
    v: &Version,
    prev: Option<&Version>,
    before: Option<i32>,
    databases: bool,
    stop_admin: Option<&Path>,
) -> Result<(), UpgradeFail> {
    let admin = places.admin();
    if let Some(bin) = stop_admin {
        stop(bin, host)?;
    }
    // The services are stopped, so nothing writes after this time. The
    // time is on disk before the switch, so setup never migrates a
    // database the log has no restore point for.
    let restore_point = crate::pitr::format_time(host.now());
    let migrates = databases && adds_migrations(places, prev, v);
    record(
        places,
        host.now(),
        &format!(
            "upgrade-start {} from={} restore-point={restore_point} migrations={}",
            v.as_str(),
            prev.map_or("none", Version::as_str),
            if migrates { "new" } else { "none" }
        ),
    )
    .map_err(|_| UpgradeFail::NoRestorePoint(places.log.clone()))?;
    let (setup, after) = match switch_and_setup(places, host, v) {
        Ok(setup) => (setup, host.admin(&admin, &["status"], false)),
        Err(e) => {
            report(&e);
            (None, None)
        }
    };
    if setup == Some(0) && !(before == Some(0) && after != Some(0)) {
        log(places, host.now(), &format!("upgrade-done {}", v.as_str()));
        return Ok(());
    }
    log(
        places,
        host.now(),
        &format!(
            "upgrade-failed {} setup={} status={}",
            v.as_str(),
            code_word(setup),
            code_word(after)
        ),
    );
    let Some(p) = prev.filter(|p| *p != v).cloned() else {
        return Err(UpgradeFail::NoRollback {
            failed: v.clone(),
            restore_point,
        });
    };
    if migrates {
        return Err(UpgradeFail::MigratedStays {
            failed: v.clone(),
            previous: p,
            restore_point,
        });
    }
    out(&[
        Part::T("  FAILED: switching back to "),
        Part::Name(p.as_str()),
    ]);
    let Ok(back) = activate(places, host, &p) else {
        log(
            places,
            host.now(),
            &format!("rollback-failed {} to={}", v.as_str(), p.as_str()),
        );
        return Err(UpgradeFail::BackFailed {
            failed: v.clone(),
            to: p,
            restore_point,
        });
    };
    log(
        places,
        host.now(),
        &format!("rolled-back-to {} setup={}", p.as_str(), code_word(back)),
    );
    let _ = host.admin(&admin, &["status"], false);
    Err(UpgradeFail::RolledBack {
        failed: v.clone(),
        to: p,
        restore_point,
        setup: back,
    })
}

fn code_word(c: Option<i32>) -> String {
    c.map_or_else(|| "none".to_owned(), |c| c.to_string())
}

/// Switches back to the installed release `v`. It takes no backup and
/// restores no database: a release older than the database's migrations
/// may refuse it, and then the operator restores to the time the upgrade
/// log names.
///
/// # Errors
///
/// [`Refusal::NotInstalled`], [`Refusal::AlreadyLive`], or
/// [`UpgradeFail::Setup`] when its setup fails.
pub fn rollback(places: &Places, host: &mut dyn Host, v: &Version) -> Result<(), UpgradeFail> {
    let _lock = lock(places)?;
    if !places.release(v).is_dir() {
        return Err(Refusal::NotInstalled(v.clone()).into());
    }
    let prev = live(places);
    if prev.as_ref() == Some(v) {
        return Err(Refusal::AlreadyLive(v.clone()).into());
    }
    out(&[
        Part::T("  rolling back from "),
        Part::Name(prev.as_ref().map_or("none", Version::as_str)),
        Part::T(" to "),
        Part::Name(v.as_str()),
    ]);
    log(
        places,
        host.now(),
        &format!(
            "rollback-start {} from={}",
            v.as_str(),
            prev.as_ref().map_or("none", Version::as_str)
        ),
    );
    preflight(places, v)?;
    host.timers(false);
    let setup = activate(places, host, v);
    host.timers(true);
    // A killed upgrade's marker stays: the operator removes it once the
    // host is checked.
    let setup = setup?;
    log(
        places,
        host.now(),
        &format!("rollback-done {} setup={}", v.as_str(), code_word(setup)),
    );
    let _ = host.admin(&places.admin(), &["status"], false);
    match setup {
        Some(0) => Ok(()),
        code => Err(UpgradeFail::Setup(code)),
    }
}

/// Refuses a host whose services do not run under systemd, and a caller
/// that is not root.
///
/// # Errors
///
/// [`Refusal::NotSystemd`] or [`Refusal::NotRoot`].
pub fn refuse_unless_root_systemd(layout: &Layout) -> Result<(), UpgradeFail> {
    if layout.cfg.services != Services::Systemd {
        return Err(Refusal::NotSystemd.into());
    }
    if !is_root() {
        return Err(Refusal::NotRoot.into());
    }
    Ok(())
}

fn finish(r: Result<(), UpgradeFail>) -> u8 {
    match r {
        Ok(()) => OK,
        Err(f) => {
            report(&f);
            f.code()
        }
    }
}

/// Upgrades the host to `tarball`. Returns the exit code.
#[must_use]
pub fn upgrade_file(config: &Path, layout: &Layout, tarball: &Path, digest: Digest) -> u8 {
    finish(refuse_unless_root_systemd(layout).and_then(|()| {
        let req = Request {
            tarball: tarball.to_owned(),
            sha256: digest,
            backups: layout.cfg.backup.is_some(),
            archiver: Account::of(crate::pg::PG_USER),
            databases: true,
        };
        if req.backups && req.archiver.is_none() {
            return Err(Refusal::NoDatabaseAccount.into());
        }
        let mut host = System {
            config: config.to_owned(),
            unit_dir: layout.unit_dir().to_owned(),
        };
        upgrade(&Places::of(layout), &mut host, &req).map(|_| ())
    }))
}

/// `fstp-admin rollback <version>`. Returns the exit code.
#[must_use]
pub fn run_rollback(config: &Path, layout: &Layout, version: &str) -> u8 {
    let Some(v) = Version::parse(version) else {
        err(&[Part::T(
            "Write the version like v0.3.0 or v0.3.0-pilot.1. fstp-admin releases lists them.",
        )]);
        return USAGE;
    };
    finish(refuse_unless_root_systemd(layout).and_then(|()| {
        let mut host = System {
            config: config.to_owned(),
            unit_dir: layout.unit_dir().to_owned(),
        };
        rollback(&Places::of(layout), &mut host, &v)
    }))
}

/// `fstp-admin releases`: the installed releases, newest install first,
/// with the live one marked.
#[must_use]
pub fn run_releases(layout: &Layout) -> u8 {
    let places = Places::of(layout);
    let live = live(&places);
    let all = installed(&places);
    if all.is_empty() {
        out(&[Part::T("No release installed under /opt/fstp/releases.")]);
    }
    for v in &all {
        out(&[
            Part::T(if live.as_ref() == Some(v) {
                "  live  "
            } else {
                "        "
            }),
            Part::Name(v.as_str()),
        ]);
    }
    OK
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;
    use std::collections::VecDeque;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("fstp-upgrade-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
        fn places(&self) -> Places {
            Places {
                root: self.0.join("opt"),
                state: self.0.join("state"),
                bin: self.0.join("bin"),
                share: self.0.join("share-fstp"),
                log: self.0.join("upgrades.log"),
                units: self.0.join("units"),
                tar: PathBuf::from(TAR),
                own_as_root: false,
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Writes a release tree `fstp-<version>` under `dir` with a marker
    /// in every binary, and returns the top directory.
    fn release_tree(dir: &Path, version: &str, marker: &str) -> PathBuf {
        let top = dir.join(format!("fstp-{version}"));
        fs::create_dir_all(top.join("bin")).unwrap();
        for b in BINARIES {
            let p = top.join("bin").join(b);
            fs::write(&p, format!("#!/bin/sh\n# {marker}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for d in SHARE_DIRS {
            fs::create_dir_all(top.join("share/fstp").join(d)).unwrap();
            fs::write(top.join("share/fstp").join(d).join("x.txt"), marker).unwrap();
        }
        for set in ["app", "vault"] {
            let dir = top.join("share/fstp/migrations").join(set);
            fs::write(dir.join("0001_base.sql"), "SELECT 1;").unwrap();
            if marker.contains("migrates") {
                fs::write(dir.join("0002_more.sql"), "SELECT 2;").unwrap();
            }
        }
        fs::write(top.join("VERSION"), format!("{version}\n{marker}\n")).unwrap();
        top
    }

    fn tarball(dir: &Path, src: &Path, name: &str) -> (PathBuf, Digest) {
        let out = dir.join(format!("{name}.tar.gz"));
        let ok = Command::new(TAR)
            .arg("-c")
            .arg("-z")
            .arg("-f")
            .arg(&out)
            .arg("-C")
            .arg(src)
            .arg(".")
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let d = Digest(fstp_crypto::sha256(&fs::read(&out).unwrap()));
        (out, d)
    }

    /// A release tarball of `version` built in its own directory.
    fn release_tarball(s: &Scratch, version: &str, marker: &str) -> (PathBuf, Digest) {
        let src = s.0.join(format!("src-{version}-{marker}"));
        release_tree(&src, version, marker);
        // Pack the top directory itself, not "./".
        let out = s.0.join(format!("{version}-{marker}.tar.gz"));
        let ok = Command::new(TAR)
            .arg("-c")
            .arg("-z")
            .arg("-f")
            .arg(&out)
            .arg("-C")
            .arg(&src)
            .arg(format!("fstp-{version}"))
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let d = Digest(fstp_crypto::sha256(&fs::read(&out).unwrap()));
        (out, d)
    }

    /// A host whose `fstp-admin` answers from a script of exit codes, one
    /// queue per command word, and records each call with the release
    /// `current` pointed to then.
    struct FakeHost {
        places: Places,
        codes: Vec<(&'static str, VecDeque<Option<i32>>)>,
        calls: Vec<(String, Option<String>)>,
        /// What each check after a stop finds still running; then none.
        running: VecDeque<Option<Vec<String>>>,
        /// Makes the upgrade log unwritable when the stop runs.
        break_log_at_stop: bool,
    }

    impl FakeHost {
        fn new(places: &Places) -> FakeHost {
            FakeHost {
                places: places.clone(),
                codes: Vec::new(),
                calls: Vec::new(),
                running: VecDeque::new(),
                break_log_at_stop: false,
            }
        }
        fn on(mut self, word: &'static str, codes: &[Option<i32>]) -> FakeHost {
            self.codes.push((word, codes.iter().copied().collect()));
            self
        }
        fn words(&self) -> Vec<String> {
            self.calls
                .iter()
                .map(|(w, v)| format!("{w}@{}", v.as_deref().unwrap_or("-")))
                .collect()
        }
    }

    impl Host for FakeHost {
        fn admin(&mut self, admin: &Path, args: &[&str], _quiet: bool) -> Option<i32> {
            let word = args[0];
            self.calls
                .push((word.to_owned(), live(&self.places).map(|v| v.0)));
            if word == "stop" && self.break_log_at_stop {
                fs::remove_file(&self.places.log).unwrap();
                fs::create_dir(&self.places.log).unwrap();
            }
            // As on the real host, a program that is not there never starts.
            if !admin.exists() {
                return None;
            }
            self.codes
                .iter_mut()
                .find(|(w, _)| *w == word)
                .and_then(|(_, q)| q.pop_front())
                .unwrap_or(Some(0))
        }
        fn now(&self) -> u64 {
            1_796_239_265
        }
        fn stop_units(&mut self) {
            self.calls
                .push(("stop-units".to_owned(), live(&self.places).map(|v| v.0)));
        }
        fn active_units(&mut self) -> Option<Vec<String>> {
            self.running.pop_front().unwrap_or_else(|| Some(Vec::new()))
        }
        fn timers(&mut self, run: bool) {
            self.calls.push((
                if run { "timers-on" } else { "timers-off" }.to_owned(),
                live(&self.places).map(|v| v.0),
            ));
        }
    }

    fn req(tarball: PathBuf, sha256: Digest, backups: bool) -> Request {
        let archiver = Some(owner_of(tarball.parent().unwrap()));
        Request {
            tarball,
            sha256,
            backups,
            archiver,
            databases: true,
        }
    }

    /// The owner and group of `path`, which the test made, so its owner
    /// bits apply to this account.
    fn owner_of(path: &Path) -> Account {
        use std::os::unix::fs::MetadataExt as _;
        let m = fs::metadata(path).unwrap();
        Account {
            uid: m.uid(),
            gids: vec![m.gid()],
        }
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn adr028_dispatch_installs_a_verified_release_before_interactive_setup() {
        let s = Scratch::new("bootstrap");
        let p = s.places();
        let config = s.0.join("missing.json");
        let (tb, digest) = release_tarball(&s, "v0.1.0", "first");
        let run = |digest: Digest| {
            let args = [
                "upgrade".into(),
                tb.display().to_string(),
                "--sha256".into(),
                digest.hex(),
            ];
            crate::dispatch(&config, false, &args, &p, || false).unwrap()
        };
        assert_eq!(run(Digest([0; 32])), USAGE);
        assert!(!p.current().exists());
        fs::create_dir_all(p.state.join("pg/vault")).unwrap();
        assert_eq!(run(digest), USAGE);
        assert!(!p.current().exists());
        fs::remove_dir_all(&p.state).unwrap();
        assert_eq!(run(digest), OK);
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert!(marker_of_live_admin(&p).contains("# first"));
        assert!(!config.exists());
        assert!(!p.log.exists());
        // Before setup, the same command places the release again.
        assert_eq!(run(digest), OK);
        assert_eq!(live(&p), Some(v("v0.1.0")));
    }

    /// ADR-028 "Install": a first install cut short before its last link
    /// is repeated by the same command, which leaves every link in place.
    #[test]
    fn adr028_a_first_install_cut_short_can_be_repeated() {
        let s = Scratch::new("bootstrap-retry");
        let p = s.places();
        let (tb, digest) = release_tarball(&s, "v0.1.0", "first");
        // The binary directory cannot be made: the switch stops there.
        fs::write(&p.bin, "").unwrap();
        assert_eq!(first_install(&p, &tb, digest), FAILED);
        assert!(p.current().symlink_metadata().is_err());
        fs::remove_file(&p.bin).unwrap();
        // As if it stopped after its first link.
        fs::create_dir_all(&p.bin).unwrap();
        symlink(p.current().join("bin/fstp-admin"), p.admin()).unwrap();
        assert_eq!(first_install(&p, &tb, digest), OK);
        assert_eq!(live(&p), Some(v("v0.1.0")));
        for b in BINARIES {
            assert!(p.bin.join(b).is_file(), "{b}");
        }
        assert!(p.share.is_dir());
    }

    /// ADR-028 "Install": a `current` link that ends in a version but
    /// dangles, or leads outside the release tree, is not an earlier
    /// first install. It is refused and stays as it was.
    #[test]
    fn adr028_a_foreign_current_link_is_not_a_first_install() {
        let s = Scratch::new("bootstrap-foreign");
        let p = s.places();
        let (tb, digest) = release_tarball(&s, "v0.1.0", "first");
        fs::create_dir_all(&p.root).unwrap();
        let elsewhere = s.0.join("elsewhere/v0.1.0");
        for target in [p.release(&v("v0.1.0")), elsewhere.clone()] {
            let _ = fs::remove_file(p.current());
            symlink(&target, p.current()).unwrap();
            if target == elsewhere {
                fs::create_dir_all(&elsewhere).unwrap();
            }
            assert_eq!(first_install(&p, &tb, digest), USAGE, "{target:?}");
            assert_eq!(fs::read_link(p.current()).unwrap(), target);
            assert!(p.admin().symlink_metadata().is_err());
        }
    }

    /// ADR-028 "Layout": on an installed host, a `current` link that
    /// dangles or leads outside the release tree, even to a directory
    /// named like an installed release, is refused before anything is
    /// staged or stopped, so a failure never goes back to that tree.
    #[test]
    fn adr028_ci_an_upgrade_refuses_a_foreign_current_link() {
        let s = Scratch::new("upgrade-foreign");
        let p = on_v009(&s);
        let releases = names(&p.releases());
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        let elsewhere = s.0.join("elsewhere/v0.0.9");
        fs::create_dir_all(elsewhere.join("bin")).unwrap();
        fs::create_dir_all(elsewhere.join("share/fstp")).unwrap();
        let dangling = p.releases().join("v0.0.8");
        for target in [elsewhere, dangling] {
            fs::remove_file(p.current()).unwrap();
            symlink(&target, p.current()).unwrap();
            let mut host = FakeHost::new(&p);
            assert_eq!(
                upgrade(&p, &mut host, &req(tb.clone(), d, false)),
                Err(UpgradeFail::Refused(Refusal::ForeignCurrent(p.current()))),
                "{target:?}"
            );
            assert!(host.calls.is_empty(), "{target:?}");
            assert_eq!(fs::read_link(p.current()).unwrap(), target);
            assert_eq!(names(&p.releases()), releases);
            assert!(!marker(&p).exists());
        }
    }

    /// ADR-028 "Install": a configuration named with --config or
    /// `FSTP_ADMIN_CONFIG` that is missing is refused, and so is a host
    /// with services whose state lies elsewhere. Neither gets a link.
    #[test]
    fn adr028_a_misplaced_configuration_installs_nothing() {
        let s = Scratch::new("misplaced");
        let p = s.places();
        let config = s.0.join("missing.json");
        let (tb, digest) = release_tarball(&s, "v0.1.0", "first");
        let args = [
            "upgrade".to_owned(),
            tb.display().to_string(),
            "--sha256".into(),
            digest.hex(),
        ];
        assert!(matches!(
            crate::dispatch(&config, true, &args, &p, || false),
            Err(crate::Fail::NoConfig(path)) if path == config
        ));
        assert!(p.current().symlink_metadata().is_err());
        // Services of a host whose paths.state is not the default.
        fs::create_dir_all(&p.units).unwrap();
        fs::write(
            p.units.join("fstp-cell.service"),
            "# Written by fstp-admin. Edit /etc/fstp/fstp.json instead.\n",
        )
        .unwrap();
        assert_eq!(
            crate::dispatch(&config, false, &args, &p, || false).unwrap(),
            USAGE
        );
        assert!(p.current().symlink_metadata().is_err());
        assert!(p.admin().symlink_metadata().is_err());
    }

    #[test]
    fn version_grammar() {
        for ok in [
            "v0.1.0",
            "v0.1.0-pilot.2",
            "v10.20.30-rc1",
            "v0.0.0-preinstall.20261202192100",
        ] {
            assert!(Version::parse(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "0.1.0",
            "v0.1",
            "v0.1.0.1",
            "v0.1.0-",
            "v0.1.0-a..b",
            "v0.1.0-a/b",
            "v0.1.0-../x",
            "v.1.0",
            "v0.1.0 ",
            "v1234567890.0.0",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert!(Version::parse(&format!("v0.0.0-{}", "a".repeat(60))).is_none());
    }

    #[test]
    fn digest_parses_lowercase_hex_only() {
        let hex = "00ff10".repeat(10) + "abcd";
        let d = Digest::parse(&hex).unwrap();
        assert_eq!(d.0[1], 0xff);
        assert_eq!(d.hex(), hex);
        assert!(Digest::parse(&hex.to_uppercase()).is_none());
        assert!(Digest::parse(&hex[..62]).is_none());
        assert!(Digest::parse(&(hex[..63].to_owned() + "g")).is_none());
    }

    #[test]
    fn ingest_refuses_a_wrong_digest_and_leaves_no_copy() {
        let s = Scratch::new("digest");
        let p = s.places();
        let (tb, d) = release_tarball(&s, "v0.1.0", "a");
        let mut wrong = d;
        wrong.0[0] ^= 1;
        assert_eq!(
            ingest(&p, &tb, wrong),
            Err(UpgradeFail::Refused(Refusal::Digest))
        );
        assert_eq!(fs::read_dir(p.incoming()).unwrap().count(), 0);
        let copy = ingest(&p, &tb, d).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), fs::read(&tb).unwrap());
        assert_eq!(
            fs::metadata(p.incoming()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn unpack_accepts_a_release_and_clears_set_id_and_write_bits() {
        let s = Scratch::new("unpack");
        let p = s.places();
        let src = s.0.join("src");
        let top = release_tree(&src, "v0.1.0", "a");
        let odd = top.join("bin/fstp-cell");
        fs::set_permissions(&odd, fs::Permissions::from_mode(0o4777)).unwrap();
        fs::set_permissions(top.join("VERSION"), fs::Permissions::from_mode(0o666)).unwrap();
        let (tb, _) = {
            let out = s.0.join("r.tar.gz");
            assert!(
                Command::new(TAR)
                    .args(["-c", "-z", "-f"])
                    .arg(&out)
                    .arg("-C")
                    .arg(&src)
                    .arg("fstp-v0.1.0")
                    .status()
                    .unwrap()
                    .success()
            );
            (out, ())
        };
        let (ver, t) = unpack(&p, &tb).unwrap();
        assert_eq!(ver, v("v0.1.0"));
        let mode = |f: &str| fs::metadata(t.join(f)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("bin/fstp-cell"), 0o755);
        assert_eq!(mode("VERSION"), 0o644);
        assert_eq!(mode("share/fstp/web/app"), 0o755);
    }

    fn unpack_refusal(build: impl FnOnce(&Path)) -> UpgradeFail {
        let s = Scratch::new("refuse");
        let p = s.places();
        let src = s.0.join("src");
        fs::create_dir_all(&src).unwrap();
        build(&src);
        let (tb, _) = tarball(&s.0, &src, "bad");
        let r = unpack(&p, &tb).unwrap_err();
        // Nothing of the refused tarball stays.
        let left: Vec<_> = fs::read_dir(p.releases()).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
        r
    }

    #[test]
    fn unpack_refuses_a_link() {
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            symlink("/etc/shadow", top.join("share/fstp/web/app/x")).unwrap();
        });
        assert_eq!(r, UpgradeFail::Refused(Refusal::Tarball("holds a link")));
    }

    #[test]
    fn unpack_refuses_a_hard_link() {
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::hard_link(top.join("VERSION"), top.join("share/fstp/web/app/v")).unwrap();
        });
        assert_eq!(
            r,
            UpgradeFail::Refused(Refusal::Tarball("holds a hard link"))
        );
    }

    #[test]
    fn unpack_refuses_two_top_directories_and_a_bad_name() {
        let r = unpack_refusal(|src| {
            release_tree(src, "v0.1.0", "a");
            fs::write(src.join("extra"), "x").unwrap();
        });
        assert_eq!(
            r,
            UpgradeFail::Refused(Refusal::Tarball("holds more than one top directory"))
        );
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::rename(top, src.join("fstp-latest")).unwrap();
        });
        assert_eq!(
            r,
            UpgradeFail::Refused(Refusal::Tarball(
                "does not hold one directory fstp-<version>"
            ))
        );
    }

    #[test]
    fn unpack_refuses_a_missing_binary_share_dir_or_wrong_version() {
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::remove_file(top.join("bin/fstp-keyd")).unwrap();
        });
        assert_eq!(r, UpgradeFail::Refused(Refusal::Tarball("lacks a binary")));
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::set_permissions(top.join("bin/fstp-edge"), fs::Permissions::from_mode(0o644))
                .unwrap();
        });
        assert_eq!(r, UpgradeFail::Refused(Refusal::Tarball("lacks a binary")));
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::remove_dir_all(top.join("share/fstp/migrations/vault")).unwrap();
        });
        assert_eq!(
            r,
            UpgradeFail::Refused(Refusal::Tarball("lacks a share directory"))
        );
        let r = unpack_refusal(|src| {
            let top = release_tree(src, "v0.1.0", "a");
            fs::write(top.join("VERSION"), "v0.2.0\n").unwrap();
        });
        assert_eq!(
            r,
            UpgradeFail::Refused(Refusal::Tarball("has a VERSION that names another version"))
        );
    }

    #[test]
    fn unpack_refuses_what_is_not_a_tarball() {
        let s = Scratch::new("garbage");
        let p = s.places();
        let f = s.0.join("x.tar.gz");
        fs::write(&f, b"not a tarball").unwrap();
        assert_eq!(
            unpack(&p, &f),
            Err(UpgradeFail::Refused(Refusal::Tarball("does not unpack")))
        );
    }

    /// A host with `v0.0.9` installed, its files marked `hand`.
    fn on_v009(s: &Scratch) -> Places {
        let p = s.places();
        let (tb, d) = release_tarball(s, "v0.0.9", "hand");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        p
    }

    /// A host whose binaries and share directory are plain files.
    fn loose_files(s: &Scratch) -> Places {
        let p = s.places();
        let src = s.0.join("hand");
        let top = release_tree(&src, "v0.0.9", "hand");
        fs::create_dir_all(&p.bin).unwrap();
        for b in BINARIES {
            fs::rename(top.join("bin").join(b), p.bin.join(b)).unwrap();
        }
        fs::rename(top.join("share/fstp"), &p.share).unwrap();
        p
    }

    fn marker_of_live_admin(p: &Places) -> String {
        fs::read_to_string(p.admin()).unwrap()
    }

    /// ADR-028 "Order": a host whose binaries or share directory are
    /// plain files, not links, is refused before anything stops.
    #[test]
    fn adr028_ci_an_upgrade_refuses_files_that_are_not_links_and_changes_nothing() {
        let s = Scratch::new("first");
        let p = loose_files(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let mut host = FakeHost::new(&p);
        let r = upgrade(&p, &mut host, &req(tb, d, true));
        assert!(
            matches!(r, Err(UpgradeFail::Refused(Refusal::NotLink(_)))),
            "{r:?}"
        );
        assert!(host.words().is_empty());
        assert!(fs::read_to_string(p.admin()).unwrap().contains("# hand"));
        assert!(fs::symlink_metadata(p.current()).is_err());
    }

    #[test]
    fn adr028_moved_binaries_require_the_archive_tool_then_backup_and_stop() {
        let s = Scratch::new("legacy");
        let p = loose_files(&s);
        let saved = s.0.join("saved-bin");
        fs::rename(&p.bin, &saved).unwrap();
        fs::rename(&p.share, s.0.join("saved-share")).unwrap();
        fs::create_dir_all(p.state.join("pg/app")).unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let request = req(tb, d, true);
        let mut host = FakeHost::new(&p);
        let backup_bin = p.bin.join("fstp-backup");
        assert_eq!(
            upgrade(&p, &mut host, &request),
            Err(Refusal::BackupTool(backup_bin.clone()).into())
        );
        assert!(host.calls.is_empty());
        assert!(live(&p).is_none());
        fs::create_dir_all(&p.bin).unwrap();
        symlink(saved.join("fstp-backup"), &backup_bin).unwrap();
        // The database user cannot search the directory it was saved in.
        fs::set_permissions(&saved, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            upgrade(&p, &mut host, &request),
            Err(Refusal::BackupTool(backup_bin.clone()).into())
        );
        assert!(host.calls.is_empty());
        fs::set_permissions(&saved, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(upgrade(&p, &mut host, &request), Ok(v("v0.1.0")));
        assert_eq!(
            host.words(),
            [
                "status@-",
                "backup@-",
                "timers-off@-",
                "stop@-",
                "setup@v0.1.0",
                "status@v0.1.0",
                "timers-on@v0.1.0"
            ]
        );
    }

    #[test]
    fn adr028_stop_failure_keeps_the_release_and_creates_no_restore_point() {
        let s = Scratch::new("stop-failed");
        let p = on_v009(&s);
        let old_log = fs::read(&p.log).unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let request = req(tb, d, false);
        for code in [None, Some(7)] {
            let mut host = FakeHost::new(&p).on("stop", &[code]);
            assert_eq!(
                upgrade(&p, &mut host, &request),
                Err(UpgradeFail::Stop(code))
            );
            assert_eq!(live(&p), Some(v("v0.0.9")));
            assert_eq!(
                host.words(),
                [
                    "status@v0.0.9",
                    "timers-off@v0.0.9",
                    "stop@v0.0.9",
                    "timers-on@v0.0.9"
                ]
            );
            let log = fs::read_to_string(&p.log).unwrap();
            assert!(!log[old_log.len()..].contains("upgrade-start"), "{log}");
            // The services were asked to stop: the operator checks them.
            assert!(marker(&p).exists());
            fs::remove_file(marker(&p)).unwrap();
        }
    }

    /// ADR-028 "Order": an older `fstp-admin` may report a failed stop as
    /// done. The upgrade asks systemd itself, and while a service still
    /// runs, or systemd cannot say, it switches nothing and records no
    /// restore point.
    #[test]
    fn adr028_a_stop_that_leaves_a_service_running_switches_nothing() {
        let s = Scratch::new("still-running");
        let p = on_v009(&s);
        let old_log = fs::read(&p.log).unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let request = req(tb, d, false);
        for (found, fail) in [
            (
                Some(vec!["fstp-cell.service".to_owned()]),
                vec!["fstp-cell.service".to_owned()],
            ),
            (None, Vec::new()),
        ] {
            let mut host = FakeHost::new(&p);
            host.running.push_back(found);
            assert_eq!(
                upgrade(&p, &mut host, &request),
                Err(UpgradeFail::StillRunning(fail))
            );
            assert_eq!(live(&p), Some(v("v0.0.9")));
            assert!(marker_of_live_admin(&p).contains("# hand"));
            let log = fs::read_to_string(&p.log).unwrap();
            assert!(!log[old_log.len()..].contains("upgrade-start"), "{log}");
            // The services were asked to stop: the operator checks them.
            assert!(marker(&p).exists());
            fs::remove_file(marker(&p)).unwrap();
            assert_eq!(
                host.words(),
                [
                    "status@v0.0.9",
                    "timers-off@v0.0.9",
                    "stop@v0.0.9",
                    "timers-on@v0.0.9"
                ]
            );
        }
    }

    /// ADR-028 "Order": a release whose `fstp-admin` cannot run on the
    /// host still goes back. The way back stops the services through
    /// systemd and never runs the failed release's `fstp-admin`.
    #[test]
    fn adr028_a_release_whose_admin_cannot_run_still_goes_back() {
        let s = Scratch::new("broken-admin");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        // Its setup and status do not start, and neither would its stop.
        let mut host = FakeHost::new(&p)
            .on("setup", &[None])
            .on("status", &[Some(0), None])
            .on("stop", &[Some(0), None]);
        let r = upgrade(&p, &mut host, &req(tb, d, false));
        assert!(
            matches!(&r, Err(UpgradeFail::RolledBack { to, setup: Some(0), .. }) if *to == v("v0.0.9")),
            "{r:?}"
        );
        assert_eq!(live(&p), Some(v("v0.0.9")));
        assert!(marker_of_live_admin(&p).contains("# hand"));
        assert_eq!(
            host.words(),
            [
                "status@v0.0.9",
                "timers-off@v0.0.9",
                "stop@v0.0.9",
                "setup@v0.1.0",
                "status@v0.1.0",
                "stop-units@v0.1.0",
                "setup@v0.0.9",
                "status@v0.0.9",
                "timers-on@v0.0.9"
            ]
        );
        // A manual rollback away from it does not need it either.
        let (tb, d) = release_tarball(&s, "v0.2.0", "two");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        let mut host = FakeHost::new(&p).on("stop", &[None]);
        rollback(&p, &mut host, &v("v0.0.9")).unwrap();
        assert!(!host.words().iter().any(|w| w.starts_with("stop@")));
        // A service that survives the stop keeps the failed release live.
        let mut host = FakeHost::new(&p);
        host.running
            .push_back(Some(vec!["fstp-vault.service".to_owned()]));
        assert_eq!(
            rollback(&p, &mut host, &v("v0.2.0")),
            Err(UpgradeFail::StillRunning(vec![
                "fstp-vault.service".to_owned()
            ]))
        );
        assert_eq!(live(&p), Some(v("v0.0.9")));
    }

    /// ADR-028 "Services": the services checked after a stop are the
    /// long-running units `fstp-admin` wrote, not timer jobs or units of
    /// other software.
    #[test]
    fn adr028_service_units_lists_the_written_services_only() {
        let s = Scratch::new("units");
        let dir = s.0.join("units");
        fs::create_dir_all(&dir).unwrap();
        let svc = "# Written by fstp-admin. Edit /etc/fstp/fstp.json instead.\n[Unit]\n";
        fs::write(dir.join("fstp-cell.service"), svc).unwrap();
        fs::write(dir.join("fstp-vault.service"), svc).unwrap();
        let (job, timer) = crate::svc::timer_units(Path::new("/x"), "backup", "daily", 0);
        fs::write(dir.join("fstp-admin-backup.service"), job).unwrap();
        fs::write(dir.join("fstp-admin-backup.timer"), timer).unwrap();
        fs::write(dir.join("nginx.service"), svc).unwrap();
        fs::write(dir.join("fstp-hand.service"), "[Unit]\n").unwrap();
        assert_eq!(
            service_units(&dir).unwrap(),
            ["fstp-cell.service", "fstp-vault.service"]
        );
        assert!(service_units(&s.0.join("missing")).unwrap().is_empty());
        assert_eq!(active_units(&[]), Some(Vec::new()));
    }

    /// ADR-028 "Services": a unit list that does not read is an error,
    /// never an empty list, so no stop counts as confirmed without it.
    #[test]
    fn adr028_a_unit_list_that_does_not_read_confirms_no_stop() {
        let s = Scratch::new("units-unread");
        let not_dir = s.0.join("units-file");
        fs::write(&not_dir, "").unwrap();
        assert_eq!(
            service_units(&not_dir),
            Err(UpgradeFail::Io("the systemd unit directory"))
        );
        // A unit file of fstp that does not open.
        let dir = s.0.join("units");
        fs::create_dir_all(&dir).unwrap();
        symlink(s.0.join("gone"), dir.join("fstp-cell.service")).unwrap();
        assert_eq!(
            service_units(&dir),
            Err(UpgradeFail::Io("the systemd unit directory"))
        );
        let mut host = System {
            config: PathBuf::from("/etc/fstp/test.json"),
            unit_dir: not_dir,
        };
        assert_eq!(host.active_units(), None);
    }

    /// ADR-028 "Going back": a rollback whose unit list does not read
    /// keeps the live release.
    #[test]
    fn adr028_a_rollback_without_a_unit_list_keeps_the_live_release() {
        let s = Scratch::new("rollback-unread");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        // As System reports a unit directory that does not read.
        let mut host = FakeHost::new(&p);
        host.running.push_back(None);
        assert_eq!(
            rollback(&p, &mut host, &v("v0.0.9")),
            Err(UpgradeFail::StillRunning(Vec::new()))
        );
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert_eq!(
            host.words(),
            ["timers-off@v0.1.0", "stop-units@v0.1.0", "timers-on@v0.1.0"]
        );
    }

    /// ADR-028 "Install": PostgreSQL runs `fstp-backup` as its own user,
    /// so root's view of the file is not enough. A path through a
    /// directory others cannot search is refused for another account; a
    /// shared path is accepted.
    #[test]
    fn adr028_backup_tool_must_be_runnable_by_the_database_user() {
        let s = Scratch::new("pg-access");
        let me = owner_of(&s.0);
        let other = Account {
            uid: me.uid.wrapping_add(4242),
            gids: vec![me.uid.wrapping_add(4242)],
        };
        let private = s.0.join("root-only");
        let shared = s.0.join("shared");
        for d in [&private, &shared] {
            fs::create_dir_all(d).unwrap();
            let tool = d.join("fstp-backup");
            fs::write(&tool, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o711)).unwrap();
        let link = s.0.join("fstp-backup");
        symlink(private.join("fstp-backup"), &link).unwrap();
        assert!(me.may_run(&link));
        // Only checked when the scratch directory itself is searchable.
        let open =
            s.0.ancestors()
                .all(|d| fs::metadata(d).is_ok_and(|m| m.permissions().mode() & 0o001 != 0));
        assert!(!other.may_run(&link));
        if open {
            assert!(other.may_run(&shared.join("fstp-backup")));
        }
        // Not executable, missing, or a directory.
        fs::set_permissions(
            private.join("fstp-backup"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(!me.may_run(&link));
        assert!(!me.may_run(&s.0.join("missing")));
        assert!(!me.may_run(&shared));
        // The owner, group and other bits each apply to their account
        // only, on a file whose owner and group are the fixture's own.
        let group = Account {
            uid: me.uid.wrapping_add(4242),
            gids: me.gids.clone(),
        };
        let file = s.0.join("modes");
        fs::write(&file, "").unwrap();
        for (mode, want) in [
            (0o100, [true, false, false]),
            (0o010, [false, true, false]),
            (0o001, [false, false, true]),
        ] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let m = fs::metadata(&file).unwrap();
            let got = [&me, &group, &other].map(|a| a.granted(&m, 1));
            assert_eq!(got, want, "{mode:o}");
        }
    }

    #[test]
    fn adr028_marker_failure_leaves_timers_running() {
        let s = Scratch::new("marker-failed");
        let p = on_v009(&s);
        // The temporary file of the marker cannot be made.
        let tmp = p.root.join("upgrade-from.tmp");
        fs::create_dir(&tmp).unwrap();
        fs::write(tmp.join("x"), "").unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let mut host = FakeHost::new(&p);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, false)),
            Err(UpgradeFail::Io("the upgrade marker"))
        );
        assert_eq!(host.words(), ["status@v0.0.9"]);
        assert_eq!(live(&p), Some(v("v0.0.9")));
    }

    #[test]
    fn upgrade_without_backup_section_takes_no_backup() {
        let s = Scratch::new("nobackup");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let mut host = FakeHost::new(&p);
        upgrade(&p, &mut host, &req(tb, d, false)).unwrap();
        assert!(!host.words().iter().any(|w| w.starts_with("backup")));
    }

    #[test]
    fn a_failed_backup_switches_nothing() {
        let s = Scratch::new("backupfail");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        let mut host = FakeHost::new(&p).on("backup", &[Some(1)]);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, true)),
            Err(UpgradeFail::Backup(Some(1)))
        );
        assert!(marker_of_live_admin(&p).contains("# hand"));
        assert!(
            !host
                .words()
                .iter()
                .any(|w| w.starts_with("stop") || w.starts_with("setup"))
        );
    }

    #[test]
    fn a_failed_setup_switches_back_and_runs_the_old_setup() {
        let s = Scratch::new("setupfail");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        let mut host = FakeHost::new(&p);
        upgrade(&p, &mut host, &req(tb1, d1, false)).unwrap();

        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p).on("setup", &[Some(1), Some(0)]);
        let r = upgrade(&p, &mut host, &req(tb2, d2, false));
        assert_eq!(
            r,
            Err(UpgradeFail::RolledBack {
                failed: v("v0.2.0"),
                to: v("v0.1.0"),
                restore_point: "2026-12-02T19:21:05Z".into(),
                setup: Some(0),
            })
        );
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert!(marker_of_live_admin(&p).contains("# one"));
        assert_eq!(
            host.words(),
            [
                "status@v0.1.0",
                "timers-off@v0.1.0",
                "stop@v0.1.0",
                "setup@v0.2.0",
                "status@v0.2.0",
                "stop-units@v0.2.0",
                "setup@v0.1.0",
                "status@v0.1.0",
                "timers-on@v0.1.0",
            ]
        );
        // The failed release stays installed for a later look.
        assert!(p.release(&v("v0.2.0")).is_dir());
        assert!(
            fs::read_to_string(&p.log)
                .unwrap()
                .contains("rolled-back-to v0.1.0 setup=0")
        );
    }

    /// ADR-028 "Going back": a failed release that ships new migrations
    /// stays live, since its migrations may have run, and the admin
    /// chooses between a fix and a restore.
    #[test]
    fn a_failed_release_with_new_migrations_stays_live() {
        let s = Scratch::new("migrates");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two-migrates");
        let mut host = FakeHost::new(&p).on("setup", &[Some(1)]);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb2, d2, false)),
            Err(UpgradeFail::MigratedStays {
                failed: v("v0.2.0"),
                previous: v("v0.1.0"),
                restore_point: "2026-12-02T19:21:05Z".into(),
            })
        );
        assert_eq!(live(&p), Some(v("v0.2.0")));
        assert_eq!(
            host.words(),
            [
                "status@v0.1.0",
                "timers-off@v0.1.0",
                "stop@v0.1.0",
                "setup@v0.2.0",
                "status@v0.2.0",
                "timers-on@v0.2.0",
            ]
        );
        assert!(fs::read_to_string(&p.log).unwrap().contains(
            "upgrade-start v0.2.0 from=v0.1.0 restore-point=2026-12-02T19:21:05Z migrations=new"
        ));
    }

    /// A second custodian's machine keeps no database, so a release with
    /// new migrations goes back like any other there.
    #[test]
    fn a_custodian_goes_back_whatever_the_migrations() {
        let s = Scratch::new("custodian");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two-migrates");
        let mut r = req(tb2, d2, false);
        r.databases = false;
        let mut host = FakeHost::new(&p).on("status", &[Some(0), Some(3), Some(0)]);
        let got = upgrade(&p, &mut host, &r);
        assert!(
            matches!(got, Err(UpgradeFail::RolledBack { .. })),
            "{got:?}"
        );
        assert_eq!(live(&p), Some(v("v0.1.0")));
    }

    #[test]
    fn adds_migrations_compares_the_migration_files() {
        let s = Scratch::new("adds");
        let p = s.places();
        for (ver, m) in [("v0.1.0", "a"), ("v0.2.0", "b"), ("v0.3.0", "c-migrates")] {
            let src = s.0.join(format!("t-{ver}"));
            let top = release_tree(&src, ver, m);
            fs::create_dir_all(p.releases()).unwrap();
            fs::rename(top, p.release(&v(ver))).unwrap();
        }
        assert!(!adds_migrations(&p, Some(&v("v0.1.0")), &v("v0.2.0")));
        assert!(adds_migrations(&p, Some(&v("v0.2.0")), &v("v0.3.0")));
        // Going down drops a file and adds none.
        assert!(!adds_migrations(&p, Some(&v("v0.3.0")), &v("v0.2.0")));
        // An unknown previous release may hold anything.
        assert!(adds_migrations(&p, None, &v("v0.2.0")));
    }

    #[test]
    fn a_healthy_host_that_turns_unhealthy_switches_back() {
        let s = Scratch::new("unhealthy");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p).on("status", &[Some(0), Some(3), Some(0)]);
        let r = upgrade(&p, &mut host, &req(tb2, d2, false));
        assert!(matches!(r, Err(UpgradeFail::RolledBack { .. })), "{r:?}");
        assert_eq!(live(&p), Some(v("v0.1.0")));
    }

    #[test]
    fn an_unhealthy_host_that_stays_unhealthy_keeps_the_new_release() {
        // An upgrade is how a broken release gets fixed, so a host that was
        // not healthy before does not go back for an unhealthy status.
        let s = Scratch::new("stillunhealthy");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p).on("status", &[Some(3), Some(3)]);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb2, d2, false)),
            Ok(v("v0.2.0"))
        );
        assert_eq!(live(&p), Some(v("v0.2.0")));
    }

    #[test]
    fn a_failed_first_release_on_an_empty_host_has_nothing_to_go_back_to() {
        let s = Scratch::new("empty");
        let p = s.places();
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        let mut host = FakeHost::new(&p).on("setup", &[Some(1)]);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, false)),
            Err(UpgradeFail::NoRollback {
                failed: v("v0.1.0"),
                restore_point: "2026-12-02T19:21:05Z".into(),
            })
        );
    }

    #[test]
    fn the_same_build_again_reruns_setup_and_another_build_is_refused() {
        let s = Scratch::new("again");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb.clone(), d, false)).unwrap();
        let mut host = FakeHost::new(&p);
        assert_eq!(upgrade(&p, &mut host, &req(tb, d, false)), Ok(v("v0.1.0")));
        assert!(host.words().contains(&"setup@v0.1.0".to_owned()));
        let (tb2, d2) = release_tarball(&s, "v0.1.0", "other");
        let mut host = FakeHost::new(&p);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb2, d2, false)),
            Err(UpgradeFail::Refused(Refusal::OtherBuild(v("v0.1.0"))))
        );
        assert!(host.calls.is_empty());
        assert!(marker_of_live_admin(&p).contains("# one"));
    }

    /// ADR-028 "Check of the tarball": a release's `VERSION` holds only
    /// the tag and the commit, so a build with the same `VERSION` but
    /// another binary or another migration is another build. It is
    /// refused, and the installed tree stays.
    #[test]
    fn adr028_ci_the_same_version_text_with_other_files_is_another_build() {
        let s = Scratch::new("same-version");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        type Change = fn(&Path);
        let changes: [(&str, Change); 3] = [
            ("binary", |top| {
                fs::write(top.join("bin/fstp-admin"), "#!/bin/sh\n# other\n").unwrap();
            }),
            ("migration", |top| {
                fs::write(
                    top.join("share/fstp/migrations/app/0002_more.sql"),
                    "SELECT 2;",
                )
                .unwrap();
            }),
            ("missing file", |top| {
                fs::remove_file(top.join("share/fstp/migrations/app/0001_base.sql")).unwrap();
            }),
        ];
        for (what, change) in changes {
            let src = s.0.join(format!("src-{what}"));
            let top = release_tree(&src, "v0.1.0", "one");
            change(&top);
            let out = s.0.join(format!("{what}.tar.gz"));
            assert!(
                Command::new(TAR)
                    .args(["-c", "-z", "-f"])
                    .arg(&out)
                    .arg("-C")
                    .arg(&src)
                    .arg("fstp-v0.1.0")
                    .status()
                    .unwrap()
                    .success()
            );
            let digest = Digest(fstp_crypto::sha256(&fs::read(&out).unwrap()));
            let mut host = FakeHost::new(&p);
            assert_eq!(
                upgrade(&p, &mut host, &req(out, digest, false)),
                Err(UpgradeFail::Refused(Refusal::OtherBuild(v("v0.1.0")))),
                "{what}"
            );
            assert!(host.calls.is_empty(), "{what}");
            assert!(marker_of_live_admin(&p).contains("# one"), "{what}");
            let installed = p.release(&v("v0.1.0"));
            assert!(
                installed
                    .join("share/fstp/migrations/app/0001_base.sql")
                    .is_file()
            );
            assert!(
                !installed
                    .join("share/fstp/migrations/app/0002_more.sql")
                    .exists()
            );
        }
    }

    /// ADR-028 "Check of the tarball": the same build matches in every
    /// permission bit. An installed file or directory that gained a
    /// set-id or sticky bit is another build, and stays as it is.
    #[test]
    fn adr028_ci_a_set_id_bit_on_the_installed_release_is_another_build() {
        for (what, path, mode) in [
            ("set-uid binary", "bin/fstp-admin", 0o4755),
            ("sticky directory", "share/fstp", 0o1755),
        ] {
            let s = Scratch::new("set-id");
            let p = on_v009(&s);
            let (tb, d) = release_tarball(&s, "v0.1.0", "one");
            upgrade(&p, &mut FakeHost::new(&p), &req(tb.clone(), d, false)).unwrap();
            let changed = p.release(&v("v0.1.0")).join(path);
            fs::set_permissions(&changed, fs::Permissions::from_mode(mode)).unwrap();
            let mut host = FakeHost::new(&p);
            assert_eq!(
                upgrade(&p, &mut host, &req(tb, d, false)),
                Err(UpgradeFail::Refused(Refusal::OtherBuild(v("v0.1.0")))),
                "{what}"
            );
            assert!(host.calls.is_empty(), "{what}");
            let kept = fs::metadata(&changed).unwrap().permissions().mode() & 0o7777;
            assert_eq!(kept, mode, "{what}");
        }
    }

    /// ADR-028 "Check of the tarball": a file of the installed release
    /// that cannot be read is an I/O failure, never another build. A
    /// shorter second file is a difference.
    #[test]
    fn adr028_ci_the_same_build_check_reports_a_read_error() {
        let s = Scratch::new("same-bytes");
        let a = s.0.join("a");
        let b = s.0.join("b");
        fs::write(&a, "same").unwrap();
        fs::write(&b, "same").unwrap();
        let open = |p: &Path| File::open(p).unwrap();
        assert!(same_bytes(&mut open(&a), &mut open(&b)).unwrap());
        // Opened for writing only, so every read fails.
        let mut unreadable = fs::OpenOptions::new().write(true).open(&b).unwrap();
        assert!(same_bytes(&mut open(&a), &mut unreadable).is_err());
        fs::write(&b, "sam").unwrap();
        assert!(!same_bytes(&mut open(&a), &mut open(&b)).unwrap());
        fs::write(&b, "").unwrap();
        assert!(!same_bytes(&mut open(&a), &mut open(&b)).unwrap());
    }

    #[test]
    fn a_second_upgrade_waits_for_the_lock() {
        let s = Scratch::new("lock");
        let p = on_v009(&s);
        let held = lock(&p).unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        let r = upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false));
        assert_eq!(r, Err(UpgradeFail::Refused(Refusal::Busy)));
        assert_eq!(r.unwrap_err().code(), FAILED);
        drop(held);
    }

    #[test]
    fn rollback_switches_to_an_installed_release_and_refuses_others() {
        let s = Scratch::new("rollback");
        let p = on_v009(&s);
        for (ver, m) in [("v0.1.0", "one"), ("v0.2.0", "two")] {
            let (tb, d) = release_tarball(&s, ver, m);
            upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        }
        let mut host = FakeHost::new(&p);
        assert_eq!(
            rollback(&p, &mut host, &v("v0.3.0")),
            Err(UpgradeFail::Refused(Refusal::NotInstalled(v("v0.3.0"))))
        );
        assert_eq!(
            rollback(&p, &mut host, &v("v0.2.0")),
            Err(UpgradeFail::Refused(Refusal::AlreadyLive(v("v0.2.0"))))
        );
        assert!(host.calls.is_empty());
        rollback(&p, &mut host, &v("v0.1.0")).unwrap();
        assert!(marker_of_live_admin(&p).contains("# one"));
        assert_eq!(
            host.words(),
            [
                "timers-off@v0.2.0",
                "stop-units@v0.2.0",
                "setup@v0.1.0",
                "timers-on@v0.1.0",
                "status@v0.1.0"
            ]
        );
        let mut host = FakeHost::new(&p).on("setup", &[Some(1)]);
        assert_eq!(
            rollback(&p, &mut host, &v("v0.2.0")),
            Err(UpgradeFail::Setup(Some(1)))
        );
    }

    #[test]
    fn prune_keeps_the_newest_and_the_live_and_previous_release() {
        let s = Scratch::new("prune");
        let p = s.places();
        // Eight installs, oldest first, and a directory that is no release.
        for i in 1..=8u64 {
            let dir = p.release(&v(&format!("v0.{i}.0")));
            fs::create_dir_all(&dir).unwrap();
            let t = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000 + i);
            File::open(&dir).unwrap().set_modified(t).unwrap();
        }
        fs::create_dir_all(p.releases().join(".unpack-1")).unwrap();
        prune(&p, &[&v("v0.8.0"), &v("v0.1.0")]);
        assert_eq!(
            installed(&p),
            ["v0.8.0", "v0.7.0", "v0.6.0", "v0.5.0", "v0.4.0", "v0.1.0"]
                .map(v)
                .to_vec()
        );
        assert!(p.releases().join(".unpack-1").exists());
        // Unprotected, the oldest beyond KEEP goes too.
        prune(&p, &[]);
        assert_eq!(installed(&p).len(), KEEP);
        assert!(!p.release(&v("v0.1.0")).exists());
    }

    #[test]
    fn switch_refuses_a_binary_path_that_is_not_a_link() {
        let s = Scratch::new("notalink");
        let p = s.places();
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        fs::remove_file(p.bin.join("fstp-cell")).unwrap();
        fs::write(p.bin.join("fstp-cell"), "hand copy").unwrap();
        assert_eq!(
            switch(&p, &v("v0.1.0")),
            Err(UpgradeFail::Io("a binary or share path that is not a link"))
        );
    }

    /// The real host runs the linked `fstp-admin` as a child with the
    /// same configuration file, so each release's setup is its own.
    #[test]
    fn the_system_host_runs_the_linked_admin_with_the_config() {
        let s = Scratch::new("system");
        let p = on_v009(&s);
        let calls = s.0.join("calls");
        let src = s.0.join("src-sys");
        let top = release_tree(&src, "v0.1.0", "sys");
        let script = format!(
            "#!/bin/sh\necho \"v0.1.0 $*\" >> {}\n[ \"$3\" = setup ] && exit 7\nexit 0\n",
            calls.display()
        );
        fs::write(top.join("bin/fstp-admin"), script).unwrap();
        let (tb, d) = tarball(&s.0, &src, "sys");
        let mut host = System {
            config: PathBuf::from("/etc/fstp/test.json"),
            unit_dir: s.0.join("units"),
        };
        // The new setup exits 7, so the host goes back to v0.0.9, whose
        // own fstp-admin (a script that exits 0) runs. The services stop
        // through systemd, not through the failed release.
        let r = upgrade(&p, &mut host, &req(tb, d, false));
        assert!(
            matches!(r, Err(UpgradeFail::RolledBack { setup: Some(0), .. })),
            "{r:?}"
        );
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(
            log,
            "v0.1.0 --config /etc/fstp/test.json setup\nv0.1.0 --config /etc/fstp/test.json status\n"
        );
    }

    #[test]
    fn exit_codes() {
        assert_eq!(UpgradeFail::Refused(Refusal::Digest).code(), USAGE);
        assert_eq!(UpgradeFail::Backup(Some(1)).code(), FAILED);
        assert_eq!(
            UpgradeFail::NoRollback {
                failed: v("v0.1.0"),
                restore_point: String::new()
            }
            .code(),
            FAILED
        );
    }

    #[test]
    fn adr028_ci_a_file_over_a_link_is_refused_before_the_services_stop() {
        let s = Scratch::new("hotfix");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        // A hot-fix copied over the link.
        let cell = p.bin.join("fstp-cell");
        fs::remove_file(&cell).unwrap();
        fs::write(&cell, "#!/bin/sh\n").unwrap();
        let (tb, d) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, false)),
            Err(UpgradeFail::Refused(Refusal::NotLink(cell)))
        );
        assert!(host.calls.is_empty(), "{:?}", host.words());
        assert_eq!(live(&p), Some(v("v0.1.0")));
        // A rollback is refused the same way.
        assert!(matches!(
            rollback(&p, &mut host, &v("v0.0.9")),
            Err(UpgradeFail::Refused(
                Refusal::NotInstalled(_) | Refusal::NotLink(_)
            ))
        ));
        assert!(host.calls.is_empty());
    }

    #[test]
    fn adr028_ci_a_switch_that_fails_after_the_stop_goes_back() {
        let s = Scratch::new("halfswitch");
        let p = on_v009(&s);
        for (ver, m) in [("v0.1.0", "one"), ("v0.2.0", "two")] {
            let (tb, d) = release_tarball(&s, ver, m);
            upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        }
        rollback(&p, &mut FakeHost::new(&p), &v("v0.1.0")).unwrap();
        // v0.2.0 lost its share directory after it was installed.
        fs::remove_dir_all(p.release(&v("v0.2.0")).join("share/fstp")).unwrap();
        let mut host = FakeHost::new(&p);
        let r = switch_over(
            &p,
            &mut host,
            &v("v0.2.0"),
            Some(&v("v0.1.0")),
            Some(0),
            true,
            Some(&p.admin()),
        );
        assert!(
            matches!(&r, Err(UpgradeFail::RolledBack { to, .. }) if *to == v("v0.1.0")),
            "{r:?}"
        );
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert_eq!(
            host.words(),
            [
                "stop@v0.1.0",
                "stop-units@v0.1.0",
                "setup@v0.1.0",
                "status@v0.1.0"
            ]
        );
    }

    #[test]
    fn adr028_ci_a_failed_way_back_says_the_services_may_be_stopped() {
        let s = Scratch::new("backfails");
        let p = on_v009(&s);
        for (ver, m) in [("v0.1.0", "one"), ("v0.2.0", "two")] {
            let (tb, d) = release_tarball(&s, ver, m);
            upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        }
        fs::remove_dir_all(p.release(&v("v0.1.0")).join("share/fstp")).unwrap();
        let mut host = FakeHost::new(&p).on("setup", &[Some(1)]);
        let r = switch_over(
            &p,
            &mut host,
            &v("v0.2.0"),
            Some(&v("v0.1.0")),
            Some(0),
            false,
            Some(&p.admin()),
        );
        assert!(
            matches!(&r, Err(UpgradeFail::BackFailed { to, .. }) if *to == v("v0.1.0")),
            "{r:?}"
        );
        assert_eq!(r.unwrap_err().code(), FAILED);
    }

    #[test]
    fn adr028_ci_a_new_server_with_a_backup_section_installs_without_a_backup() {
        let s = Scratch::new("fresh");
        let p = s.places();
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        let mut host = FakeHost::new(&p);
        assert_eq!(upgrade(&p, &mut host, &req(tb, d, true)), Ok(v("v0.1.0")));
        assert!(!host.words().iter().any(|w| w.starts_with("backup")));
        assert!(host.words().contains(&"setup@v0.1.0".to_owned()));
    }

    #[test]
    fn adr028_ci_a_backup_that_does_not_start_is_not_status_zero() {
        let s = Scratch::new("nobackup");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        let mut host = FakeHost::new(&p).on("backup", &[None]);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, true)),
            Err(UpgradeFail::Backup(None))
        );
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    /// ADR-028 "Interrupted upgrade": while the marker of an upgrade that
    /// did not finish remains, an upgrade refuses with a non-zero status
    /// and changes nothing: no release is unpacked, no command runs, the
    /// log and the marker stay. Once the marker is removed it proceeds.
    #[test]
    fn adr028_ci_an_interrupted_upgrade_is_refused_and_changes_nothing() {
        let s = Scratch::new("killed");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        // As if an upgrade from v0.0.9 was killed after the switch.
        fs::write(marker(&p), "v0.0.9\n").unwrap();
        let releases = names(&p.releases());
        let log = fs::read(&p.log).unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p);
        let r = upgrade(&p, &mut host, &req(tb2.clone(), d2, false));
        assert_eq!(
            r,
            Err(UpgradeFail::Refused(Refusal::Interrupted {
                from: Some(v("v0.0.9")),
                marker: marker(&p),
                log: p.log.clone(),
            }))
        );
        assert_ne!(r.unwrap_err().code(), OK);
        assert!(host.calls.is_empty());
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert_eq!(names(&p.releases()), releases);
        assert_eq!(fs::read(&p.log).unwrap(), log);
        assert_eq!(fs::read_to_string(marker(&p)).unwrap(), "v0.0.9\n");
        // A marker that names no release is refused the same way.
        fs::write(marker(&p), "garbled").unwrap();
        assert!(matches!(
            upgrade(&p, &mut host, &req(tb2.clone(), d2, false)),
            Err(UpgradeFail::Refused(Refusal::Interrupted {
                from: None,
                ..
            }))
        ));
        // A rollback leaves the marker for the operator to remove.
        rollback(&p, &mut host, &v("v0.0.9")).unwrap();
        assert!(marker(&p).exists());
        fs::remove_file(marker(&p)).unwrap();
        assert_eq!(
            upgrade(&p, &mut FakeHost::new(&p), &req(tb2, d2, false)),
            Ok(v("v0.2.0"))
        );
        assert!(!marker(&p).exists());
    }

    /// ADR-028 "Interrupted upgrade": once the marker is written, every
    /// failure keeps it, so the next upgrade waits for the operator's
    /// check. Only a finished upgrade, or a switch back whose setup
    /// passed, removes it.
    #[test]
    fn adr028_ci_the_marker_stays_after_a_failure_once_shutdown_began() {
        type Arrange = fn(&Places) -> FakeHost;
        let cases: [(&str, Arrange, bool); 7] = [
            (
                "stop fails",
                |p| FakeHost::new(p).on("stop", &[Some(7)]),
                true,
            ),
            (
                "a unit still runs",
                |p| {
                    let mut h = FakeHost::new(p);
                    h.running.push_back(Some(vec!["fstp-cell.service".into()]));
                    h
                },
                true,
            ),
            (
                "systemd cannot say",
                |p| {
                    let mut h = FakeHost::new(p);
                    h.running.push_back(None);
                    h
                },
                true,
            ),
            (
                "no restore point",
                |p| {
                    let mut h = FakeHost::new(p);
                    h.break_log_at_stop = true;
                    h
                },
                true,
            ),
            (
                "back, but its setup fails",
                |p| FakeHost::new(p).on("setup", &[Some(1), Some(1)]),
                true,
            ),
            (
                "back, and its setup passes",
                |p| FakeHost::new(p).on("setup", &[Some(1), Some(0)]),
                false,
            ),
            ("done", |p| FakeHost::new(p), false),
        ];
        for (what, arrange, kept) in cases {
            let s = Scratch::new("marker-kept");
            let p = on_v009(&s);
            let (tb, d) = release_tarball(&s, "v0.1.0", "one");
            let mut host = arrange(&p);
            let r = upgrade(&p, &mut host, &req(tb, d, false));
            assert_eq!(r.is_ok(), what == "done", "{what}: {r:?}");
            assert_eq!(marker(&p).exists(), kept, "{what}");
            if kept {
                assert_eq!(fs::read_to_string(marker(&p)).unwrap(), "v0.0.9\n");
                let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
                let mut next = FakeHost::new(&p);
                assert!(
                    matches!(
                        upgrade(&p, &mut next, &req(tb2, d2, false)),
                        Err(UpgradeFail::Refused(Refusal::Interrupted { .. }))
                    ),
                    "{what}"
                );
                assert!(next.calls.is_empty(), "{what}");
            }
        }
        // A failed release that migrated stays live, and so does the marker.
        let s = Scratch::new("marker-migrated");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "one-migrates");
        let mut host = FakeHost::new(&p).on("setup", &[Some(1)]);
        assert!(matches!(
            upgrade(&p, &mut host, &req(tb, d, false)),
            Err(UpgradeFail::MigratedStays { .. })
        ));
        assert!(marker(&p).exists());
    }

    /// ADR-028 "Order": the restore point is on disk before the switch.
    /// When it cannot be written, the upgrade stops with the services
    /// stopped and nothing switched, and no setup runs.
    #[test]
    fn adr028_ci_a_restore_point_that_does_not_write_switches_nothing() {
        let s = Scratch::new("no-restore-point");
        let p = on_v009(&s);
        let (tb, d) = release_tarball(&s, "v0.1.0", "new");
        // Only the write after the stop fails.
        let mut host = FakeHost::new(&p);
        host.break_log_at_stop = true;
        assert_eq!(
            upgrade(&p, &mut host, &req(tb, d, false)),
            Err(UpgradeFail::NoRestorePoint(p.log.clone()))
        );
        assert_eq!(
            host.words(),
            [
                "status@v0.0.9",
                "timers-off@v0.0.9",
                "stop@v0.0.9",
                "timers-on@v0.0.9"
            ]
        );
        assert_eq!(live(&p), Some(v("v0.0.9")));
        assert!(marker_of_live_admin(&p).contains("# hand"));
    }

    /// ADR-028 "Order": the upgrade-begin record ties the restore point
    /// to its attempt. After an earlier successful upgrade, a begin record
    /// that cannot be written stops the upgrade before the marker, the
    /// timers or the stop, though the marker directory is writable.
    #[test]
    fn adr028_ci_a_begin_record_that_does_not_write_stops_nothing() {
        let s = Scratch::new("no-begin");
        let p = on_v009(&s);
        let (tb1, d1) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb1, d1, false)).unwrap();
        assert!(
            fs::read_to_string(&p.log)
                .unwrap()
                .contains("upgrade-done v0.1.0")
        );
        fs::remove_file(&p.log).unwrap();
        fs::create_dir(&p.log).unwrap();
        // The marker directory stays writable.
        fs::write(p.root.join("writable"), "").unwrap();
        let (tb2, d2) = release_tarball(&s, "v0.2.0", "two");
        let mut host = FakeHost::new(&p);
        assert_eq!(
            upgrade(&p, &mut host, &req(tb2, d2, false)),
            Err(UpgradeFail::Io("the upgrade log"))
        );
        assert_eq!(host.words(), ["status@v0.1.0"]);
        assert_eq!(live(&p), Some(v("v0.1.0")));
        assert!(!marker(&p).exists());
        assert!(fs::read_dir(&p.log).unwrap().next().is_none());
    }

    /// ADR-028 "Interrupted upgrade": a first install refuses while the
    /// marker of an earlier upgrade remains. It stages nothing and leaves
    /// the marker, the log and the links as they were.
    #[test]
    fn adr028_ci_a_first_install_refuses_an_interrupted_upgrade() {
        let s = Scratch::new("first-killed");
        let p = s.places();
        fs::create_dir_all(&p.root).unwrap();
        fs::write(
            marker(&p),
            "v0.0.9
",
        )
        .unwrap();
        let (tb, digest) = release_tarball(&s, "v0.1.0", "first");
        let config = s.0.join("missing.json");
        let args = [
            "upgrade".into(),
            tb.display().to_string(),
            "--sha256".into(),
            digest.hex(),
        ];
        assert_eq!(
            crate::dispatch(&config, false, &args, &p, || false).unwrap(),
            USAGE
        );
        assert_eq!(first_install(&p, &tb, digest), USAGE);
        assert!(p.current().symlink_metadata().is_err());
        assert!(p.admin().symlink_metadata().is_err());
        assert!(!p.releases().join("v0.1.0").exists());
        assert!(!p.log.exists());
        assert_eq!(
            fs::read_to_string(marker(&p)).unwrap(),
            "v0.0.9
"
        );
    }

    #[test]
    fn adr028_ci_versions_order_by_semantic_versioning() {
        let order = [
            "v0.1.0-alpha",
            "v0.1.0-alpha.1",
            "v0.1.0-alpha.beta",
            "v0.1.0-beta",
            "v0.1.0-beta.2",
            "v0.1.0-beta.11",
            "v0.1.0-rc.1",
            "v0.1.0",
            "v0.2.0-pilot.3",
            "v0.2.0",
            "v0.10.0",
            "v1.0.0",
        ];
        for w in order.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        assert!(v("v1.0.0") != v("v01.0.0"));
        assert_ne!(v("v1.0.0").cmp(&v("v01.0.0")), Ordering::Equal);
    }

    #[test]
    fn adr028_ci_a_rerun_sweeps_what_a_killed_run_left() {
        let s = Scratch::new("sweep");
        let p = on_v009(&s);
        fs::create_dir_all(p.releases().join(".unpack-999999999/x")).unwrap();
        fs::create_dir_all(p.incoming()).unwrap();
        fs::write(p.incoming().join("upload-999999999.tar.gz"), "x").unwrap();
        let (tb, d) = release_tarball(&s, "v0.1.0", "one");
        upgrade(&p, &mut FakeHost::new(&p), &req(tb, d, false)).unwrap();
        assert!(!p.releases().join(".unpack-999999999").exists());
        assert!(!p.incoming().join("upload-999999999.tar.gz").exists());
    }

    #[test]
    fn adr028_ci_a_dot_entry_cannot_open_the_unpack_directory() {
        let s = Scratch::new("dotentry");
        let p = s.places();
        let src = s.0.join("src");
        release_tree(&src, "v0.1.0", "one");
        fs::set_permissions(&src, fs::Permissions::from_mode(0o777)).unwrap();
        // Packed as "./", so the archive carries a 0777 "./" entry.
        let (tb, _) = tarball(&s.0, &src, "dot");
        let (_, top) = unpack(&p, &tb).unwrap();
        let tmp = unpack_dir(&top).unwrap();
        let mode = fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
