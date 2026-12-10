//! `fstp-admin setup` (ADR-028 "One operator command" and "Setup is
//! resumable").
//!
//! The steps run in a fixed order. Each one checks its own result first
//! and skips when it is done, saying so. A failed step stops the run and
//! names what to fix. The next run starts again from the top and skips
//! what is done.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

use fstp_pki::cert::CertKind;

use crate::config::Services;
use crate::fail::{Cause, Fail};
use crate::layout::{Cluster, Entry, Layout};
use crate::pki::{Ca, Issued, Leaf, needs_issue, random_hex, write_pair};
use crate::render::{self, CELL_TUNNEL_NAME, Facts, Route, VAULT_TUNNEL_NAME, WITNESS_NAME};
use crate::say::{Part, out};
use crate::stack;
use crate::state::{State, write_atomic};
use crate::svc::{Manager, run_logged, run_ok};

const LOOPBACK: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::LOCALHOST)];

/// The host CAs.
pub struct Cas {
    /// The application cluster CA.
    pub app_db: Ca,
    /// The vault cluster CA.
    pub vault_db: Ca,
    /// The cell CA.
    pub cell: Ca,
    /// The tunnel CA.
    pub tunnel: Ca,
    /// The witness CA.
    pub witness: Ca,
    /// The self-signed origin CA, when the admin named no certificate.
    pub origin: Option<Ca>,
}

/// Opens or creates the host CAs.
///
/// # Errors
///
/// [`Fail::Step`] when a CA does not open or write.
pub fn cas(layout: &Layout) -> Result<Cas, Fail> {
    let dir = layout.ca_dir();
    let f = |e| Fail::Step("certificates", Cause::Pki(e));
    std::fs::create_dir_all(&dir).map_err(|_| Fail::Step("certificates", Cause::Io))?;
    Ok(Cas {
        app_db: Ca::open_or_create(&dir, "fstp-app-db-ca").map_err(f)?,
        vault_db: Ca::open_or_create(&dir, "fstp-vault-db-ca").map_err(f)?,
        cell: Ca::open_or_create(&dir, "fstp-cell-ca").map_err(f)?,
        tunnel: Ca::open_or_create(&dir, "fstp-tunnel-ca").map_err(f)?,
        witness: Ca::open_or_create(&dir, "fstp-witness-ca").map_err(f)?,
        origin: match layout.cfg.tls {
            Some(_) => None,
            None => Some(Ca::open_or_create(&dir, "fstp-self-signed-origin-ca").map_err(f)?),
        },
    })
}

fn say_done(step: &'static str, did: bool) {
    if did {
        out(&[Part::T("  done     "), Part::T(step)]);
    } else {
        out(&[
            Part::T("  skipped  "),
            Part::T(step),
            Part::T(" (already done)"),
        ]);
    }
}

fn step_err(step: &'static str) -> impl Fn(Cause) -> Fail {
    move |c| Fail::Step(step, c)
}

fn io(step: &'static str) -> impl Fn(std::io::Error) -> Fail {
    move |_| Fail::Step(step, Cause::Io)
}

/// The cell id of the host, drawn once.
///
/// # Errors
///
/// [`Fail::Step`] when the state does not write.
pub fn cell_id(state: &mut State) -> Result<[u8; 16], Fail> {
    let hex = match state.get("cell") {
        Some(h) => h.to_owned(),
        None => {
            let h = random_hex(16).map_err(|e| Fail::Step("ids", Cause::Pki(e)))?;
            state.set("cell", &h).map_err(io("ids"))?;
            h
        }
    };
    let bytes = crate::witness::unhex(&hex).ok_or(Fail::Step("ids", Cause::Io))?;
    bytes.try_into().map_err(|_| Fail::Step("ids", Cause::Io))
}

/// Gives `path` to `user` in systemd mode.
pub fn own_path(layout: &Layout, path: &Path, user: &str) -> Result<(), Cause> {
    if layout.cfg.services == Services::Systemd {
        let mut c = Command::new("chown");
        c.arg("-R").arg(format!("{user}:{user}")).arg(path);
        run_ok(&mut c, &Manager::new(layout).log())?;
    }
    Ok(())
}

fn need_file(path: &Path, what: &'static str) -> Result<(), Fail> {
    if path.is_file() {
        Ok(())
    } else {
        Err(Fail::Missing(path.to_owned(), what))
    }
}

/// The group and other permission bits a secret file must not have.
const NOT_PRIVATE: u32 = 0o077;

/// Checks that the secret file `path` exists and, when it lies in the
/// `traversable` directory, that only its owner can read it. A secret
/// elsewhere, such as a `tls.key` in `/etc/ssl/private`, keeps the
/// protection of its own directory.
fn need_secret(path: &Path, what: &'static str, traversable: Option<&Path>) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt;
    need_file(path, what)?;
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_owned());
    if !traversable.is_some_and(|dir| real(path).starts_with(real(dir))) {
        return Ok(());
    }
    let mode = std::fs::metadata(path)
        .map_err(|_| Fail::Missing(path.to_owned(), what))?
        .permissions()
        .mode();
    if mode & NOT_PRIVATE == 0 {
        Ok(())
    } else {
        Err(Fail::Exposed(path.to_owned(), what))
    }
}

/// Checks what the admin supplies before anything changes.
///
/// # Errors
///
/// [`Fail`] naming the first thing missing.
pub fn preflight(layout: &Layout) -> Result<(), Fail> {
    let cfg = &layout.cfg;
    match cfg.services {
        Services::Systemd => {
            let uid = Command::new("id").arg("-u").output().ok();
            let root = uid.is_some_and(|o| o.stdout.starts_with(b"0\n"));
            if !root {
                return Err(Fail::NotRoot);
            }
            need_file(&layout.bin("fstp-keyd"), "the fstp-keyd binary")?;
        }
        Services::Direct => {
            if std::env::var("FSTP_DEPLOYMENT_MODE").as_deref() != Ok("development") {
                return Err(Fail::NotDevelopment);
            }
            match &cfg.custody_simulator {
                Some(p) => need_file(p, "the custody simulator binary")?,
                None => return Err(Fail::NoSimulator),
            }
        }
    }
    for b in [
        "fstp-cell",
        "fstp-vault",
        "fstp-witness",
        "fstp-edge",
        "fstp-pgagent",
    ] {
        need_file(&layout.bin(b), "a platform binary")?;
    }
    if cfg.backup.is_some() {
        need_file(&layout.bin("fstp-backup"), "the fstp-backup binary")?;
    }
    if crate::route::ROUTE_FEED {
        need_file(&layout.bin("fstp-control"), "the fstp-control binary")?;
    }
    for b in ["initdb", "postgres", "psql"] {
        need_file(&layout.pg_bin(b), "a PostgreSQL 16 program (paths.pg_bin)")?;
    }
    for c in Cluster::ALL {
        let dir = layout.migrations(c);
        if !dir.is_dir() {
            return Err(Fail::Missing(dir, "the migration files (paths.share)"));
        }
    }
    let traversable = (cfg.services == Services::Systemd).then_some(cfg.paths.etc.as_path());
    need_secret(
        &cfg.mail.password_file,
        "the mail relay password (mail.password_file)",
        traversable,
    )?;
    if let Some(t) = &cfg.tls {
        need_file(&t.cert, "the public certificate (tls.cert)")?;
        need_secret(&t.key, "the public certificate key (tls.key)", traversable)?;
    }
    if let Some(b) = &cfg.backup {
        need_file(
            &b.access_key_file,
            "the object store access key id (backup.access_key_file)",
        )?;
        need_secret(
            &b.secret_key_file,
            "the object store secret key (backup.secret_key_file)",
            traversable,
        )?;
        for c in &b.copies {
            need_file(
                &c.access_key_file,
                "the access key id of a further object store (backup.copies)",
            )?;
            need_secret(
                &c.secret_key_file,
                "the secret key of a further object store (backup.copies)",
                traversable,
            )?;
        }
    }
    Ok(())
}

fn users(layout: &Layout) -> Result<bool, Fail> {
    if layout.cfg.services != Services::Systemd {
        return Ok(false);
    }
    let mut did = false;
    for u in stack::USERS {
        if stack::gid_of(u).is_some() {
            continue;
        }
        let mut c = Command::new("useradd");
        c.args([
            "--system",
            "--user-group",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            u,
        ]);
        run_ok(&mut c, &Manager::new(layout).log()).map_err(|e| Fail::Step("users", e.into()))?;
        did = true;
    }
    Ok(did)
}

fn keyd(layout: &Layout, m: &Manager, entries: &[Entry]) -> Result<bool, Fail> {
    let mut did = false;
    for e in entries {
        let pass = layout.keyd_passphrase(*e);
        if !pass.is_file() {
            let p = random_hex(32).map_err(|c| Fail::Step("key custody", Cause::Pki(c)))?;
            write_atomic(&pass, format!("{p}\n").as_bytes(), 0o600).map_err(io("key custody"))?;
            did = true;
        }
        if layout.cfg.services == Services::Direct {
            for role in e.roles() {
                if let Some(dir) = layout.keyd_socket(*e, role).parent() {
                    std::fs::create_dir_all(dir).map_err(io("key custody"))?;
                }
            }
        }
        for s in stack::keyd(layout, *e) {
            did |= m
                .ensure(&s)
                .map_err(|c| Fail::Step("key custody", c.into()))?;
        }
    }
    Ok(did)
}

fn issue_to(
    ca: &Ca,
    dir: &Path,
    cert: &str,
    key: &str,
    leaf: &Leaf<'_>,
    step: &'static str,
) -> Result<Option<Issued>, Fail> {
    if !needs_issue(&dir.join(cert)) {
        return Ok(None);
    }
    let issued = ca
        .issue(leaf)
        .map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
    write_pair(dir, cert, key, &issued).map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
    Ok(Some(issued))
}

fn copy(from: &Path, to: &Path, step: &'static str) -> Result<(), Fail> {
    let bytes = std::fs::read(from).map_err(io(step))?;
    write_atomic(to, &bytes, 0o600).map_err(io(step))
}

/// The public keys that other service users read by name, such as
/// `fstp-witness register` running as the witness's user, and their kinds.
const PUBLIC_KEYS: [(&str, StagedKey); 3] = [
    ("anchor.pub", StagedKey::Composite),
    ("vault-anchor.pub", StagedKey::Composite),
    ("ticket.pub", StagedKey::Ed25519),
];

/// Sets the permission bits of `path` to `mode` when it is a `kind` and
/// they differ, whatever the umask did at creation.
fn set_mode_of(
    path: &Path,
    kind: fn(&std::fs::Metadata) -> bool,
    mode: u32,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::symlink_metadata(path)?;
    if kind(&m) && m.permissions().mode() & 0o777 != mode {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// The kind of public key a service writes to its staging directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StagedKey {
    /// A composite ML-DSA-65 and Ed25519 key: an anchor key or the
    /// witness receipt key.
    Composite,
    /// An Ed25519 key: the ticket key.
    Ed25519,
}

impl StagedKey {
    /// The length of the key in bytes.
    const fn len(self) -> usize {
        match self {
            StagedKey::Composite => fstp_crypto::composite::PUBLIC_KEY_LEN,
            StagedKey::Ed25519 => fstp_crypto::sig::ED25519_PUBLIC_KEY_LEN,
        }
    }

    /// The longest text of a key of this kind: its hex digits and the
    /// newline.
    const fn line_len(self) -> usize {
        self.len().saturating_mul(2).saturating_add(1)
    }

    /// Whether `bytes` is a key of this kind.
    fn holds(self, bytes: &[u8]) -> bool {
        match self {
            StagedKey::Composite => {
                fstp_crypto::composite::CompositePublicKey::from_bytes(bytes).is_ok()
            }
            StagedKey::Ed25519 => fstp_crypto::composite::ed25519_public_key_check(bytes).is_ok(),
        }
    }
}

/// Parses the text of a staged public key file: one line of lowercase hex
/// of a key of `kind`, ended by a newline. Returns the line to publish,
/// encoded again from the key. `None` for any other text.
#[must_use]
pub fn parse_staged_key(text: &[u8], kind: StagedKey) -> Option<Vec<u8>> {
    if text.len() > kind.line_len() {
        return None;
    }
    let line = text.strip_suffix(b"\n")?;
    let bytes = std::str::from_utf8(line)
        .ok()
        .and_then(crate::witness::unhex)?;
    if !kind.holds(&bytes) {
        return None;
    }
    let mut out = crate::pki::hex(&bytes).into_bytes();
    out.push(b'\n');
    Some(out)
}

/// `O_NOFOLLOW | O_NONBLOCK` of the target. std names neither, and no
/// crate that does is on the runtime allowlist.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const NO_FOLLOW_NO_WAIT: i32 = 0o400_000 | 0o4000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const NO_FOLLOW_NO_WAIT: i32 = 0o100_000 | 0o4000;
#[cfg(target_os = "macos")]
const NO_FOLLOW_NO_WAIT: i32 = 0x100 | 0x4;
#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
)))]
compile_error!("set O_NOFOLLOW | O_NONBLOCK of this target in NO_FOLLOW_NO_WAIT");

/// Reads the public key file at `path` and returns the line to publish.
///
/// Checks the opened file's type and link count, then validates its
/// bounded hex line for the requested key type. The open follows no link
/// and does not wait, so a FIFO or a link swapped into a service-owned
/// staging directory is refused rather than read or waited on. Root never
/// publishes a file the service user could not read.
///
/// # Errors
///
/// The error of the open or the read, or
/// [`std::io::ErrorKind::InvalidData`] for an entry or content that is
/// refused.
pub(crate) fn read_staged_key(path: &Path, kind: StagedKey) -> std::io::Result<Vec<u8>> {
    let limit = u64::try_from(kind.line_len())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let text = read_regular(path, limit)?;
    parse_staged_key(&text, kind).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// Reads at most `limit` bytes of the file at `path`.
///
/// Opens the final path component without following a symlink or waiting
/// for a FIFO writer. Requires a regular file with one link, then reads
/// at most `limit` bytes plus one.
///
/// # Errors
///
/// The error of the open or the read, or
/// [`std::io::ErrorKind::InvalidData`] for a link, another kind of entry,
/// a file with more than one link, or a file longer than `limit`.
pub(crate) fn read_regular(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let refused = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(NO_FOLLOW_NO_WAIT)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            // The no-follow open of a link fails with ELOOP, which std
            // names no kind for.
            return match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_symlink() => Err(refused()),
                _ => Err(e),
            };
        }
    };
    let opened = file.metadata()?;
    if !opened.is_file() || opened.nlink() != 1 {
        return Err(refused());
    }
    let mut text = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut text)?;
    if u64::try_from(text.len()).map_or(true, |n| n > limit) {
        return Err(refused());
    }
    Ok(text)
}

/// Publishes the public key staged at `from` to `to` at 0644, once
/// [`read_staged_key`] accepts it.
///
/// # Errors
///
/// As [`read_staged_key`], or the error of the write.
pub(crate) fn publish_key(from: &Path, to: &Path, kind: StagedKey) -> std::io::Result<()> {
    let bytes = read_staged_key(from, kind)?;
    write_atomic(to, &bytes, 0o644)?;
    set_mode_of(to, std::fs::Metadata::is_file, 0o644)
}

fn copy_public(from: &Path, to: &Path, kind: StagedKey, step: &'static str) -> Result<(), Fail> {
    publish_key(from, to, kind).map_err(io(step))
}

/// Publishes each public key again at 0644 once it reads as a key of its
/// kind. Hosts set up before this change hold 0600 copies that other
/// service users cannot read. A file that is not a valid key keeps its
/// mode, and setup stops and names it.
fn open_public_keys(public: &Path, step: &'static str) -> Result<(), Fail> {
    for (name, kind) in PUBLIC_KEYS {
        let path = public.join(name);
        match read_staged_key(&path, kind) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(Fail::BadPublicKey(path));
            }
            Err(e) => return Err(io(step)(e)),
            Ok(line) => {
                write_atomic(&path, &line, 0o644).map_err(io(step))?;
                set_mode_of(&path, std::fs::Metadata::is_file, 0o644).map_err(io(step))?;
            }
        }
    }
    Ok(())
}

fn open_public_dir(public: &Path) -> std::io::Result<()> {
    set_mode_of(public, std::fs::Metadata::is_dir, 0o755)
}

const ETC_TRAVERSE: u32 = 0o111;

/// In systemd mode, adds the search bits to the configuration directory
/// so each service user reaches its own credentials by name. Read and
/// write bits stay as they are. Direct mode runs every service as the
/// admin's user and leaves the directory alone, since its preflight does
/// not check secret modes. Returns whether the mode changed.
fn open_etc(etc: &Path, services: Services) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    match services {
        Services::Systemd => {}
        Services::Direct => return Ok(false),
    }
    let mode = std::fs::metadata(etc)?.permissions().mode() & 0o7777;
    if mode & ETC_TRAVERSE == ETC_TRAVERSE {
        return Ok(false);
    }
    std::fs::set_permissions(etc, std::fs::Permissions::from_mode(mode | ETC_TRAVERSE))?;
    Ok(true)
}

/// Starts cluster `c` with `start` once its server pair belongs to the
/// database user again, through `run`. An existing cluster's pair that an
/// earlier renewal left to root would stop the cluster from starting.
fn start_cluster(
    layout: &Layout,
    c: Cluster,
    run: impl FnOnce(&mut std::process::Command) -> Result<(), crate::svc::RunFail>,
    start: impl FnOnce() -> Result<bool, crate::svc::RunFail>,
) -> Result<(), Fail> {
    crate::pg::own_server_tls_with(layout, c, run)
        .map_err(|e| Fail::Step("databases", e.into()))?;
    start().map_err(|e| Fail::Step("databases", e.into()))?;
    Ok(())
}

fn put(to: &Path, bytes: &[u8], step: &'static str) -> Result<(), Fail> {
    if std::fs::read(to).is_ok_and(|b| b == bytes) {
        return Ok(());
    }
    write_atomic(to, bytes, 0o600).map_err(io(step))
}

/// Writes the origin certificate of `hosts` to `dir`: the admin's, or one
/// from the self-signed origin CA.
fn origin(
    layout: &Layout,
    cas: &Cas,
    dir: &Path,
    hosts: &[&str],
    step: &'static str,
) -> Result<(), Fail> {
    match (&layout.cfg.tls, &cas.origin) {
        (Some(t), _) => {
            copy(&t.cert, &dir.join("origin.pem"), step)?;
            copy(&t.key, &dir.join("origin.key"), step)
        }
        (None, Some(ca)) => {
            issue_to(
                ca,
                dir,
                "origin.pem",
                "origin.key",
                &Leaf {
                    cn: hosts.first().copied().unwrap_or("origin"),
                    ou: None,
                    kind: CertKind::Server,
                    dns: hosts,
                    ips: &[],
                },
                step,
            )?;
            Ok(())
        }
        (None, None) => Err(Fail::Step(step, Cause::Io)),
    }
}

/// The certificates and credentials of every service, issued again when
/// they near their end (`renew` runs this too). Returns the facts the
/// configuration files need.
///
/// # Errors
///
/// [`Fail::Step`] naming the step.
pub fn credentials(
    layout: &Layout,
    state: &mut State,
    cas: &Cas,
    cell: [u8; 16],
) -> Result<Facts, Fail> {
    let step = "credentials";
    let mkdir = |d: &Path| std::fs::create_dir_all(d).map_err(io(step));
    // Cell.
    let c = layout.creds("cell");
    mkdir(&c)?;
    put(&c.join("db-ca.pem"), &cas.app_db.pem, step)?;
    for stem in crate::pg::service_logins(Cluster::App) {
        let name = crate::pg::role(Cluster::App, &cell, stem);
        issue_to(
            &cas.app_db,
            &c,
            &format!("{stem}.pem"),
            &format!("{stem}.key"),
            &Leaf {
                cn: &name,
                ou: None,
                kind: CertKind::Client,
                dns: &[],
                ips: &[],
            },
            step,
        )?;
    }
    issue_to(
        &cas.tunnel,
        &c,
        "tunnel.pem",
        "tunnel.key",
        &Leaf {
            cn: CELL_TUNNEL_NAME,
            ou: None,
            kind: CertKind::Server,
            dns: &[CELL_TUNNEL_NAME],
            ips: &[],
        },
        step,
    )?;
    put(&c.join("tunnel-ca.pem"), &cas.tunnel.pem, step)?;
    let domain = layout.cfg.domain.clone();
    origin(layout, cas, &c, &[&domain], step)?;
    issue_to(
        &cas.cell,
        &c,
        "internal.pem",
        "internal.key",
        &Leaf {
            cn: "cell",
            ou: None,
            kind: CertKind::Server,
            dns: &["localhost"],
            ips: &LOOPBACK,
        },
        step,
    )?;
    put(&c.join("cell-ca.pem"), &cas.cell.pem, step)?;
    issue_to(
        &cas.cell,
        &c,
        "witness.pem",
        "witness.key",
        &Leaf {
            cn: "cell-witness",
            ou: Some("cell-witness"),
            kind: CertKind::Client,
            dns: &[],
            ips: &[],
        },
        step,
    )?;
    put(&c.join("witness-ca.pem"), &cas.witness.pem, step)?;
    issue_to(
        &cas.cell,
        &c,
        "vault.pem",
        "vault.key",
        &Leaf {
            cn: "cell-app",
            ou: Some("cell-app"),
            kind: CertKind::Client,
            dns: &[],
            ips: &[],
        },
        step,
    )?;
    put(&c.join("vault-ca.pem"), &cas.cell.pem, step)?;
    copy(
        &layout.cfg.mail.password_file,
        &c.join("mail.password"),
        step,
    )?;
    if let Some(ca) = &layout.cfg.mail.ca_file {
        copy(ca, &c.join("mail-ca.pem"), step)?;
    }
    // Vault.
    let v = layout.creds("vault");
    mkdir(&v)?;
    put(&v.join("db-ca.pem"), &cas.vault_db.pem, step)?;
    for stem in crate::pg::service_logins(Cluster::Vault) {
        let name = crate::pg::role(Cluster::Vault, &cell, stem);
        issue_to(
            &cas.vault_db,
            &v,
            &format!("{stem}.pem"),
            &format!("{stem}.key"),
            &Leaf {
                cn: &name,
                ou: None,
                kind: CertKind::Client,
                dns: &[],
                ips: &[],
            },
            step,
        )?;
    }
    issue_to(
        &cas.cell,
        &v,
        "internal.pem",
        "internal.key",
        &Leaf {
            cn: "vault",
            ou: None,
            kind: CertKind::Server,
            dns: &["localhost"],
            ips: &LOOPBACK,
        },
        step,
    )?;
    put(&v.join("cell-ca.pem"), &cas.cell.pem, step)?;
    issue_to(
        &cas.tunnel,
        &v,
        "tunnel.pem",
        "tunnel.key",
        &Leaf {
            cn: VAULT_TUNNEL_NAME,
            ou: None,
            kind: CertKind::Server,
            dns: &[VAULT_TUNNEL_NAME],
            ips: &[],
        },
        step,
    )?;
    put(&v.join("tunnel-ca.pem"), &cas.tunnel.pem, step)?;
    let vault_host = layout.vault_host();
    origin(layout, cas, &v, &[&vault_host], step)?;
    issue_to(
        &cas.cell,
        &v,
        "witness.pem",
        "witness.key",
        &Leaf {
            cn: "vault-witness",
            ou: Some("vault-witness"),
            kind: CertKind::Client,
            dns: &[],
            ips: &[],
        },
        step,
    )?;
    put(&v.join("witness-ca.pem"), &cas.witness.pem, step)?;
    // Witness.
    let w = layout.creds("witness");
    mkdir(&w)?;
    issue_to(
        &cas.witness,
        &w,
        "server.pem",
        "server.key",
        &Leaf {
            cn: WITNESS_NAME,
            ou: None,
            kind: CertKind::Server,
            dns: &[WITNESS_NAME],
            ips: &LOOPBACK,
        },
        step,
    )?;
    put(&w.join("cell-ca.pem"), &cas.cell.pem, step)?;
    // The route feed of lane L15 names its edge by id, in the CN of the
    // edge's certificate, and serves the feed under a certificate of its own.
    let edge_cn = if crate::route::ROUTE_FEED {
        let id = match state.get("edge-id") {
            Some(id) => id.to_owned(),
            None => {
                let id = random_hex(16).map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
                state.set("edge-id", &id).map_err(io(step))?;
                id
            }
        };
        let k = layout.creds("control");
        mkdir(&k)?;
        put(&k.join("control-ca.pem"), &cas.tunnel.pem, step)?;
        issue_to(
            &cas.tunnel,
            &k,
            "control.pem",
            "control-key.pem",
            &Leaf {
                cn: render::FEED_NAME,
                ou: None,
                kind: CertKind::Server,
                dns: &[render::FEED_NAME],
                ips: &LOOPBACK,
            },
            step,
        )?;
        own_path(layout, &k, stack::CONTROL_USER).map_err(step_err(step))?;
        format!("edge_{id}")
    } else {
        "edge".to_owned()
    };
    // Edge.
    let e = layout.creds("edge");
    mkdir(&e)?;
    if crate::route::ROUTE_FEED && !state.done("edge-feed-cert") {
        // The certificate of the route-file edge has no edge id in its CN.
        let _ = std::fs::remove_file(e.join("tunnel.pem.expires"));
        state.mark("edge-feed-cert").map_err(io(step))?;
    }
    issue_to(
        &cas.tunnel,
        &e,
        "tunnel.pem",
        "tunnel.key",
        &Leaf {
            cn: &edge_cn,
            ou: None,
            kind: CertKind::Client,
            dns: &[],
            ips: &[],
        },
        step,
    )?;
    put(&e.join("tunnel-ca.pem"), &cas.tunnel.pem, step)?;
    // The database superusers renew with the rest.
    for (cl, ca) in [(Cluster::App, &cas.app_db), (Cluster::Vault, &cas.vault_db)] {
        if needs_issue(&layout.pg_dir(cl).join("super.pem")) && layout.pg_dir(cl).is_dir() {
            crate::pg::issue_super(layout, cl, ca).map_err(|e| Fail::Step(step, e.into()))?;
        }
        let log = Manager::new(layout).log();
        server_tls(layout, state, cl, ca, step, |cmd| {
            crate::svc::run_ok(cmd, &log)
        })?;
    }
    if layout.cfg.services == Services::Systemd {
        for (dir, user) in [
            (&c, stack::CELL_USER),
            (&v, stack::VAULT_USER),
            (&w, stack::WITNESS_USER),
            (&e, stack::EDGE_USER),
        ] {
            own_path(layout, dir, user).map_err(step_err(step))?;
        }
    }
    facts(layout, state, cell)
}

/// Issues cluster `c`'s server pair when due, then gives it back to the
/// database user through `run`. The new digest stays pending until that
/// repair succeeds, and only then becomes `server-spki.<cluster>`. A
/// renewal that fails at the repair still sees the digest change when it
/// runs again, so it restarts the database.
///
/// # Errors
///
/// [`Fail::Step`] of `step` for the issue, the repair or the state.
pub(crate) fn server_tls(
    layout: &Layout,
    state: &mut State,
    c: Cluster,
    ca: &Ca,
    step: &'static str,
    run: impl FnOnce(&mut std::process::Command) -> Result<(), crate::svc::RunFail>,
) -> Result<(), Fail> {
    let pending = format!("server-spki-pending.{}", c.name());
    let tls = layout.pg_data(c).join("tls");
    if tls.is_dir()
        && let Some(i) = issue_to(
            ca,
            &tls,
            "server.pem",
            "server.key",
            &Leaf {
                cn: "127.0.0.1",
                ou: Some(c.kind()),
                kind: CertKind::Server,
                dns: &["localhost"],
                ips: &LOOPBACK,
            },
            step,
        )?
    {
        state
            .set(&pending, &crate::pki::hex(&i.spki_sha256))
            .map_err(io(step))?;
    }
    // Every run, so a pair an earlier renewal left to root is repaired.
    crate::pg::own_server_tls_with(layout, c, run).map_err(|e| Fail::Step(step, e.into()))?;
    if let Some(digest) = state.get(&pending).map(str::to_owned) {
        state
            .set(&format!("server-spki.{}", c.name()), &digest)
            .map_err(io(step))?;
        state.remove(&pending).map_err(io(step))?;
    }
    Ok(())
}

/// Reads the published public key `name` of `kind` in `public` for the
/// configuration files, through [`read_staged_key`]. `None` while the key
/// does not exist yet.
///
/// # Errors
///
/// [`Fail::BadPublicKey`] for a file that is not a valid key of its kind,
/// such as a link, a FIFO or other text, or [`Fail::Step`] for another
/// read error.
fn published_key(
    public: &Path,
    name: &str,
    kind: StagedKey,
    step: &'static str,
) -> Result<Option<String>, Fail> {
    let path = public.join(name);
    match read_staged_key(&path, kind) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err(Fail::BadPublicKey(path)),
        Err(e) => Err(io(step)(e)),
        Ok(line) => match String::from_utf8(line) {
            Ok(text) => Ok(Some(text.trim_end().to_owned())),
            Err(_) => Err(Fail::BadPublicKey(path)),
        },
    }
}

/// The facts of the configuration files, from the files on disk. The
/// receipt and ticket keys are validated before anything uses them.
///
/// # Errors
///
/// [`Fail::Step`] when a needed file is missing, or
/// [`Fail::BadPublicKey`] when a published key is not a valid key.
pub fn facts(layout: &Layout, state: &State, cell: [u8; 16]) -> Result<Facts, Fail> {
    let step = "configuration files";
    let public = layout.public_dir();
    let receipt = published_key(&public, "receipt.pub", StagedKey::Composite, step)?;
    let ticket = published_key(&public, "ticket.pub", StagedKey::Ed25519, step)?;
    let spki = |c: Cluster| -> Result<[u8; 32], Fail> {
        state
            .get(&format!("server-spki.{}", c.name()))
            .and_then(crate::witness::unhex)
            .and_then(|b| b.try_into().ok())
            .ok_or(Fail::Step(step, Cause::Io))
    };
    let witness_ca = Ca::open_or_create(&layout.ca_dir(), "fstp-witness-ca")
        .map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
    Ok(Facts {
        cell,
        app_server_spki: spki(Cluster::App)?,
        vault_server_spki: spki(Cluster::Vault)?,
        witness_ca_spki: witness_ca.spki_sha256(),
        receipt_keys: receipt.into_iter().collect(),
        ticket_key: ticket,
        assets: layout.assets().is_dir(),
        edge_id: state.get("edge-id").map(str::to_owned),
    })
}

/// Writes every service's configuration file whose inputs exist.
///
/// # Errors
///
/// [`Fail::Step`] when a file does not write.
pub fn write_configs(layout: &Layout, f: &Facts) -> Result<(), Fail> {
    let step = "configuration files";
    let cell_dir = layout.creds("cell");
    if !f.receipt_keys.is_empty() {
        let mut lines = String::new();
        for k in &f.receipt_keys {
            lines.push_str(k);
            lines.push('\n');
        }
        put(
            &cell_dir.join("witness-receipt-keys"),
            lines.as_bytes(),
            step,
        )?;
    }
    let write = |name: &str, text: &str| -> Result<(), Fail> {
        let path = layout.config_file(name);
        if std::fs::read_to_string(&path).is_ok_and(|t| t == text) {
            return Ok(());
        }
        write_atomic(&path, text.as_bytes(), 0o644).map_err(io(step))
    };
    // ADR-028 record of lane L27: with backups, the cell and the vault
    // take keystore snapshots in the same bucket, with the same key files.
    if let Some(b) = &layout.cfg.backup {
        for (service, user) in [("cell", stack::CELL_USER), ("vault", stack::VAULT_USER)] {
            let dir = layout.creds(service);
            std::fs::create_dir_all(&dir).map_err(io(step))?;
            // ADR-028 record of lane `m10/backup-followups`: store `n` from
            // 1 takes `s3-<n>-access-key-id` and `s3-<n>-secret-access-key`.
            let mut files = vec![
                (b.access_key_file.clone(), "s3-access-key-id".to_owned()),
                (b.secret_key_file.clone(), "s3-secret-access-key".to_owned()),
            ];
            for (i, s) in b.copies.iter().enumerate() {
                let n = i.saturating_add(1);
                files.push((s.access_key_file.clone(), format!("s3-{n}-access-key-id")));
                files.push((
                    s.secret_key_file.clone(),
                    format!("s3-{n}-secret-access-key"),
                ));
            }
            for (from, to) in &files {
                let bytes = std::fs::read(from).map_err(io(step))?;
                let file = dir.join(to);
                put(&file, &bytes, step)?;
                own_path(layout, &file, user).map_err(step_err(step))?;
            }
        }
    }
    write("cell", &render::cell(layout, f))?;
    if let Some(v) = render::vault(layout, f) {
        write("vault", &v)?;
    }
    write("witness", &render::witness(layout))?;
    if crate::route::ROUTE_FEED {
        let pem = std::fs::read_to_string(layout.creds("control").join("control.pem"))
            .unwrap_or_default();
        if let (Some(id), Some(pin)) = (&f.edge_id, crate::route::pem_pin(&pem)) {
            write("control", &render::control(layout, id))?;
            write("edge", &render::edge_feed(layout, &pin))?;
        }
    } else {
        write("edge", &render::edge(layout))?;
    }
    Ok(())
}

/// This host's own route.
#[must_use]
pub fn own_route(layout: &Layout, cell: [u8; 16]) -> Route {
    let pin = |p: PathBuf| {
        let pem = std::fs::read_to_string(p).unwrap_or_default();
        crate::route::pem_pin(&pem).unwrap_or_default()
    };
    Route {
        cell: crate::pki::hex(&cell),
        host: layout.cfg.domain.clone(),
        app: layout.cell_tunnel().to_string(),
        app_pin: pin(layout.creds("cell").join("tunnel.pem")),
        vault: layout.vault_origin().to_string(),
        vault_pin: pin(layout.creds("vault").join("tunnel.pem")),
    }
}

/// Runs `fstp-cell <args>` (or another service binary) as its user, with
/// its configuration, and requires status 0.
fn host_command(
    layout: &Layout,
    user: &str,
    binary: &str,
    env: (&str, PathBuf),
    args: &[&std::ffi::OsStr],
    step: &'static str,
) -> Result<(), Fail> {
    let mut c = stack::as_user(layout, user, &layout.bin(binary));
    c.env(env.0, env.1).args(args);
    match run_logged(&mut c, &Manager::new(layout).log()).map_err(|e| Fail::Step(step, e.into()))? {
        Some(0) => Ok(()),
        code => Err(Fail::Step(
            step,
            Cause::Run(crate::svc::RunFail::Exit(layout.bin(binary), code)),
        )),
    }
}

/// Checks that every `fstp-keyd` entry reaches its custodian. Without a
/// custodian, production says it is the next thing to pair.
fn custodian_step(layout: &Layout) -> Result<(), Fail> {
    use crate::custodian::{Link, check};
    if layout.cfg.services != Services::Systemd {
        return Ok(());
    }
    if layout.cfg.custodian.is_none() {
        out(&[Part::T(
            "  waiting  second custodian: run fstp-admin pair-custodian <host> to pair it",
        )]);
        return Ok(());
    }
    for e in crate::custodian::guarded_entries() {
        if check(layout, e) == Link::Unreachable {
            return Err(Fail::Step(
                "custodian",
                Cause::Run(crate::svc::RunFail::Exit(layout.bin("fstp-keyd"), Some(4))),
            ));
        }
    }
    out(&[Part::T("  checked  second custodian linked")]);
    Ok(())
}

/// Runs every step of `setup`.
///
/// # Errors
///
/// [`Fail`] naming the step that stopped the run.
#[allow(
    clippy::too_many_lines,
    reason = "the steps read in order in one place"
)]
pub fn run(layout: &Layout) -> Result<(), Fail> {
    preflight(layout)?;
    let traversable = open_etc(&layout.cfg.paths.etc, layout.cfg.services)
        .map_err(io("configuration directory"))?;
    if layout.cfg.services == Services::Systemd {
        say_done("configuration directory traversable", traversable);
    }
    let m = Manager::new(layout);
    std::fs::create_dir_all(layout.admin_dir()).map_err(io("state"))?;
    let mut state = State::load(&layout.admin_dir().join("state")).map_err(io("state"))?;
    let cell = cell_id(&mut state)?;
    out(&[
        Part::T("Setting up "),
        Part::Name(&layout.cfg.domain),
        Part::T(", cell "),
        Part::Name(&crate::pki::hex(&cell)),
    ]);

    say_done("operating system users", users(layout)?);

    // ADR-028 record of lane `m10/guard-key`: the guard client
    // certificates exist before any fstp-keyd unit loads them.
    if layout.cfg.custodian.is_some() && layout.cfg.services == Services::Systemd {
        say_done(
            "custodian certificates",
            crate::custodian::ensure_clients(layout)?,
        );
    }

    // Key custody: the four fstp-keyd entries.
    say_done(
        "key custody (fstp-keyd)",
        keyd(layout, &m, &[Entry::Cell, Entry::CellKeys, Entry::Vault])?,
    );

    let cas = cas(layout)?;
    out(&[Part::T("  checked  certificate authorities")]);

    // PostgreSQL.
    let mut created = false;
    for (c, ca) in [(Cluster::App, &cas.app_db), (Cluster::Vault, &cas.vault_db)] {
        // The server key digest, for `registered_servers`; `credentials`
        // records a renewed one.
        if let Some(spki) =
            crate::pg::init_cluster(layout, c, ca).map_err(|e| Fail::Step("databases", e.into()))?
        {
            state
                .set(
                    &format!("server-spki.{}", c.name()),
                    &crate::pki::hex(&spki),
                )
                .map_err(io("databases"))?;
            created = true;
        }
        crate::pg::write_agent(layout, c, ca, &cas.tunnel)
            .map_err(|e| Fail::Step("databases", e.into()))?;
        let log = m.log();
        start_cluster(
            layout,
            c,
            |cmd| crate::svc::run_ok(cmd, &log),
            || m.ensure(&crate::pg::service(layout, c)),
        )?;
    }
    say_done("database clusters", created);

    credentials(layout, &mut state, &cas, cell)?;
    for c in Cluster::ALL {
        let creds = layout.creds(match c {
            Cluster::App => "cell",
            Cluster::Vault => "vault",
        });
        crate::pg::provision(layout, &mut state, c, &cell, &creds)
            .map_err(|e| Fail::Step("databases", e.into()))?;
    }
    if layout.cfg.services == Services::Systemd {
        own_path(layout, &layout.creds("cell"), stack::CELL_USER).map_err(step_err("databases"))?;
        own_path(layout, &layout.creds("vault"), stack::VAULT_USER)
            .map_err(step_err("databases"))?;
    }
    out(&[Part::T("  checked  cell databases, roles and migrations")]);

    // The witness's custody and its receipt key.
    keyd(layout, &m, &[Entry::Witness])?;
    let public = layout.public_dir();
    std::fs::create_dir_all(&public).map_err(io("witness keys"))?;
    open_public_dir(&public).map_err(io("witness keys"))?;
    write_atomic(
        &layout.config_file("witness"),
        render::witness(layout).as_bytes(),
        0o644,
    )
    .map_err(io("witness keys"))?;
    own_path(layout, &layout.creds("witness"), stack::WITNESS_USER)
        .map_err(step_err("witness keys"))?;
    let did = crate::witness::init_keys(layout, &public)
        .map_err(|e| Fail::Step("witness keys", e.into()))?;
    say_done("witness receipt key", did);

    // The cell's files and keys.
    let f = facts(layout, &state, cell)?;
    write_configs(layout, &f)?;
    let cell_key_file = layout.creds("cell").join("cell-keys.sealed");
    if cell_key_file.is_file() && public.join("ticket.pub").is_file() {
        say_done("cell keys", false);
    } else {
        let tmp = layout.admin_dir().join("cell-public");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(io("cell keys"))?;
        own_path(layout, &tmp, stack::CELL_USER).map_err(step_err("cell keys"))?;
        host_command(
            layout,
            stack::CELL_USER,
            "fstp-cell",
            ("FSTP_CELL_CONFIG", layout.config_file("cell")),
            &["init-keys".as_ref(), tmp.as_os_str()],
            "cell keys",
        )?;
        copy_public(
            &tmp.join("anchor.pub"),
            &public.join("anchor.pub"),
            StagedKey::Composite,
            "cell keys",
        )?;
        copy_public(
            &tmp.join("ticket.pub"),
            &public.join("ticket.pub"),
            StagedKey::Ed25519,
            "cell keys",
        )?;
        say_done("cell keys", true);
    }

    // The vault's file and keys.
    let f = facts(layout, &state, cell)?;
    write_configs(layout, &f)?;
    if public.join("vault-anchor.pub").is_file() {
        say_done("vault keys", false);
    } else {
        let tmp = layout.admin_dir().join("vault-public");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(io("vault keys"))?;
        own_path(layout, &tmp, stack::VAULT_USER).map_err(step_err("vault keys"))?;
        host_command(
            layout,
            stack::VAULT_USER,
            "fstp-vault",
            ("FSTP_VAULT_CONFIG", layout.config_file("vault")),
            &["init-keys".as_ref(), tmp.as_os_str()],
            "vault keys",
        )?;
        copy_public(
            &tmp.join("anchor.pub"),
            &public.join("vault-anchor.pub"),
            StagedKey::Composite,
            "vault keys",
        )?;
        say_done("vault keys", true);
    }

    // Register the cell with the witness, then start the witness.
    if state.done("witness-register") {
        say_done("witness registration", false);
    } else {
        let w = stack::witness(layout);
        m.stop(&w)
            .map_err(|e| Fail::Step("witness registration", e.into()))?;
        open_public_keys(&public, "witness registration")?;
        crate::witness::register(layout, &crate::pki::hex(&cell), &public)
            .map_err(|e| Fail::Step("witness registration", e.into()))?;
        state
            .mark("witness-register")
            .map_err(io("witness registration"))?;
        say_done("witness registration", true);
    }
    if layout.cfg.services == Services::Systemd {
        own_path(layout, &layout.witness_store(), stack::WITNESS_USER)
            .map_err(step_err("witness"))?;
        own_path(layout, &layout.creds("witness"), stack::WITNESS_USER)
            .map_err(step_err("witness"))?;
    }
    say_done(
        "witness running",
        m.ensure(&stack::witness(layout))
            .map_err(|e| Fail::Step("witness", e.into()))?,
    );
    restart_for_snapshot_upgrade(layout, &m, "vault", &stack::vault(layout))?;
    say_done(
        "vault running",
        m.ensure(&stack::vault(layout))
            .map_err(|e| Fail::Step("vault", e.into()))?,
    );

    // The tenant part, the first admin, then the cell (ADR-026 record of
    // lane L18, "Setup order of a pilot", step 1).
    if state.done("provision-tenant") {
        say_done("tenant provisioning", false);
    } else {
        m.stop(&stack::cell(layout))
            .map_err(|e| Fail::Step("tenant provisioning", e.into()))?;
        host_command(
            layout,
            stack::CELL_USER,
            "fstp-cell",
            ("FSTP_CELL_CONFIG", layout.config_file("cell")),
            &[
                "provision-tenant".as_ref(),
                "--agreements".as_ref(),
                layout.cfg.agreements.as_ref(),
            ],
            "tenant provisioning",
        )?;
        state
            .mark("provision-tenant")
            .map_err(io("tenant provisioning"))?;
        say_done("tenant provisioning", true);
        out(&[
            Part::T("  note     agreement versions recorded as accepted: "),
            Part::Name(&layout.cfg.agreements),
            Part::T(" (SaaS terms, DPA, sub-processors)"),
        ]);
    }
    if state.done("first-admin") {
        say_done("first admin invitation", false);
    } else {
        let token = layout.token_file();
        if token.exists() {
            return Err(Fail::Missing(
                token,
                "nothing: move the old first admin token file away",
            ));
        }
        m.stop(&stack::cell(layout))
            .map_err(|e| Fail::Step("first admin", e.into()))?;
        let tmp = layout.admin_dir().join("first-admin");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(io("first admin"))?;
        own_path(layout, &tmp, stack::CELL_USER).map_err(step_err("first admin"))?;
        let out_file = tmp.join("token");
        crate::cellcmd::first_admin(layout, &layout.cfg.operator_email, &out_file)?;
        let bytes = std::fs::read(&out_file).map_err(io("first admin"))?;
        write_atomic(&token, &bytes, 0o600).map_err(io("first admin"))?;
        let _ = std::fs::remove_dir_all(&tmp);
        state.mark("first-admin").map_err(io("first admin"))?;
        say_done("first admin invitation", true);
        crate::cellcmd::refresh_admins(layout, &mut state, false)?;
    }
    restart_for_snapshot_upgrade(layout, &m, "cell", &stack::cell(layout))?;
    say_done(
        "cell running",
        m.ensure(&stack::cell(layout))
            .map_err(|e| Fail::Step("cell", e.into()))?,
    );

    // The route feed of lane L15, before the edge that polls it.
    if crate::route::ROUTE_FEED {
        say_done("route feed custody", keyd(layout, &m, &[Entry::Control])?);
        for (dir, user) in [
            (layout.state("control"), stack::CONTROL_USER),
            (layout.state("edge"), stack::EDGE_USER),
        ] {
            std::fs::create_dir_all(&dir).map_err(io("route feed"))?;
            own_path(layout, &dir, user).map_err(step_err("route feed"))?;
        }
        if layout.creds("control").join("route-feed.key").is_file() {
            say_done("route feed key", false);
        } else {
            let tmp = layout.admin_dir().join("feed-public");
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).map_err(io("route feed"))?;
            own_path(layout, &tmp, stack::CONTROL_USER).map_err(step_err("route feed"))?;
            host_command(
                layout,
                stack::CONTROL_USER,
                "fstp-control",
                ("FSTP_CONTROL_CONFIG", layout.config_file("control")),
                &["init-route-feed".as_ref(), tmp.as_os_str()],
                "route feed",
            )?;
            copy(
                &tmp.join("route-feed.pub"),
                &layout.creds("edge").join("route-feed.pub"),
                "route feed",
            )?;
            own_path(layout, &layout.creds("edge"), stack::EDGE_USER)
                .map_err(step_err("route feed"))?;
            say_done("route feed key", true);
        }
        say_done(
            "route feed running",
            m.ensure(&stack::control(layout))
                .map_err(|e| Fail::Step("route feed", e.into()))?,
        );
    }
    // The edge and this cell's route.
    crate::route::ensure_own(layout, &m, cell)?;
    say_done(
        "edge running",
        m.ensure(&stack::edge(layout))
            .map_err(|e| Fail::Step("edge", e.into()))?,
    );

    // The second custodian: each entry reaches it, and the first check
    // makes the entry's first guard (ADR-028 record of lane
    // `m10/guard-key`).
    custodian_step(layout)?;

    // Backups.
    match crate::ops::setup_backups(layout, &m, &mut state, &cas)? {
        Some(did) => say_done("backups", did),
        None => out(&[Part::T(
            "  waiting  backups: add \"backup\" to the configuration file to turn them on",
        )]),
    }
    m.timer(
        "fstp-admin-renew",
        &layout.bin("fstp-admin"),
        "renew",
        "*-*-* 03:30:00",
    )
    .map_err(|e| Fail::Step("timers", e.into()))?;
    // ADR-028 record of lane L20: the status file of the web page System,
    // every 15 minutes, and once now.
    m.timer(
        "fstp-admin-report",
        &layout.bin("fstp-admin"),
        "report",
        "*:0/15",
    )
    .map_err(|e| Fail::Step("timers", e.into()))?;
    crate::status::report_quietly(layout);

    out(&[Part::T("")]);
    out(&[Part::T("Setup is complete.")]);
    if !state.done("first-admin-delivered") {
        out(&[
            Part::T("The first admin's invitation is in "),
            Part::P(&layout.token_file()),
            Part::T("."),
        ]);
        out(&[Part::T(
            "Hand each of its two lines to the first admin through a different channel, then delete the file.",
        )]);
        out(&[
            Part::T("They open https://"),
            Part::Name(&layout.cfg.domain),
            Part::T("/auth/invite#<line 1><line 2> and enrol a passkey."),
        ]);
    }
    out(&[Part::T(
        "fstp-admin backup-keys copies the keys and their passphrases off this host, for example to a USB stick. fstp-admin status says when.",
    )]);
    if !state.done("first-admin-verified") {
        out(&[Part::T(
            "Next, on the web: the first admin enrols and invites the second admin by email. Then check both admins' IDs in person and run fstp-admin verify. fstp-admin status walks you through it.",
        )]);
    }
    out(&[Part::T(
        "Run fstp-admin status at any time to see what to do next.",
    )]);
    Ok(())
}

/// The magic of a version 1 snapshot key file of `service`, `cell` or
/// `vault` (ADR-004 record of lane L17). `fstp-admin` reads only these 22
/// bytes, so it reaches no custody (ADR-028 record of lane
/// `m10/backup-followups`, row "Snapshot key upgrade").
fn snapshot_v1_magic(service: &str) -> Option<(&'static str, &'static [u8; 22])> {
    match service {
        "cell" => Some(("cell-snapshot.key", b"fstp-cell-snapshots-v1")),
        "vault" => Some(("vault-snapshot.key", b"fstp-vault-snapshot-v1")),
        _ => None,
    }
}

/// Whether the credentials directory of `service` holds a version 1
/// snapshot key file, which the service upgrades at its next start
/// (ADR-012 record of lane m10/backup-followups, row "Upgrade").
#[must_use]
pub fn snapshot_key_v1(layout: &Layout, service: &str) -> bool {
    let Some((name, magic)) = snapshot_v1_magic(service) else {
        return false;
    };
    std::fs::read(layout.creds(service).join(name))
        .is_ok_and(|b| b.get(..magic.len()) == Some(&magic[..]))
}

/// Stops `s` when its snapshot key file is version 1, so the start that
/// follows upgrades it and takes a fresh snapshot a minute later (ADR-028
/// record of lane `m10/backup-followups`, row "Snapshot key upgrade").
fn restart_for_snapshot_upgrade(
    layout: &Layout,
    m: &Manager,
    service: &str,
    s: &crate::svc::Service,
) -> Result<(), Fail> {
    if snapshot_key_v1(layout, service) {
        m.stop(s)
            .map_err(|e| Fail::Step("snapshot key", e.into()))?;
        out(&[
            Part::T("  note     the "),
            Part::T(if service == "cell" { "cell" } else { "vault" }),
            Part::T(" upgrades its snapshot key at this start"),
        ]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fstp-admin-{tag}-{}", random_hex(8).unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A layout under `root` in `services` mode.
    fn layout_in(root: &Path, services: &str) -> Layout {
        let text = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},"services":"{services}",
            "paths":{{"etc":"{0}/etc","state":"{0}/state","bin":"{0}/bin","pg_bin":"/usr/lib/postgresql/16/bin"}}}}"#,
            root.display()
        );
        Layout::new(crate::config::decode(text.as_bytes()).unwrap())
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn set_mode(path: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn adr028_preflight_refuses_a_secret_other_users_can_read() {
        let root = scratch("secret");
        let f = root.join("mail.password");
        std::fs::write(&f, b"x").unwrap();
        for (m, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o644, false),
            (0o604, false),
        ] {
            set_mode(&f, m);
            match need_secret(&f, "a secret", Some(&root)) {
                Ok(()) => assert!(ok, "mode {m:o} passed"),
                Err(Fail::Exposed(p, _)) => assert!(!ok && p == f, "mode {m:o}"),
                Err(e) => panic!("mode {m:o}: {e:?}"),
            }
        }
        assert!(matches!(
            need_secret(&root.join("none"), "a secret", Some(&root)),
            Err(Fail::Missing(..))
        ));
        set_mode(&f, 0o644);
        let elsewhere = scratch("secret-elsewhere");
        assert!(need_secret(&f, "a secret", Some(&elsewhere)).is_ok());
        assert!(need_secret(&f, "a secret", None).is_ok());
        assert!(matches!(
            need_secret(&root.join("none"), "a secret", None),
            Err(Fail::Missing(..))
        ));
        std::fs::remove_dir_all(&elsewhere).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028: direct mode never changes the configuration directory, so
    /// a private one stays private. Its preflight does not check secret
    /// modes, so search bits could expose a readable secret by name.
    #[test]
    fn adr028_direct_setup_leaves_the_configuration_directory_alone() {
        let root = scratch("etc-direct");
        let etc = root.join("etc");
        std::fs::create_dir(&etc).unwrap();
        for before in [0o700, 0o750, 0o755] {
            set_mode(&etc, before);
            assert!(
                !open_etc(&etc, Services::Direct).unwrap(),
                "mode {before:o}"
            );
            assert_eq!(mode(&etc), before, "mode {before:o}");
        }
        assert!(!open_etc(&root.join("missing"), Services::Direct).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn adr028_setup_makes_the_configuration_directory_traversable_only() {
        let root = scratch("etc");
        let etc = root.join("etc");
        std::fs::create_dir(&etc).unwrap();
        for (before, after, changed) in [
            (0o700, 0o711, true),
            (0o750, 0o751, true),
            (0o711, 0o711, false),
            (0o755, 0o755, false),
        ] {
            set_mode(&etc, before);
            assert_eq!(
                open_etc(&etc, Services::Systemd).unwrap(),
                changed,
                "mode {before:o}"
            );
            assert_eq!(mode(&etc), after, "mode {before:o}");
        }
        assert_eq!(
            open_etc(&root.join("missing"), Services::Systemd)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A composite public key as `init-keys` stages it.
    fn composite_line() -> Vec<u8> {
        let k = fstp_crypto::composite::generate().unwrap();
        let mut line = crate::pki::hex(&k.public_key().to_bytes()).into_bytes();
        line.push(b'\n');
        line
    }

    /// An Ed25519 public key as `fstp-cell init-keys` stages it.
    fn ed25519_line() -> Vec<u8> {
        let k = fstp_crypto::sig::Ed25519SigningKey::generate().unwrap();
        let mut line = crate::pki::hex(&k.public_key()).into_bytes();
        line.push(b'\n');
        line
    }

    /// ADR-028: a staged line of each kind parses to itself.
    #[test]
    fn adr028_staged_key_parses_each_kind_to_itself() {
        for (kind, line) in [
            (StagedKey::Composite, composite_line()),
            (StagedKey::Ed25519, ed25519_line()),
        ] {
            assert_eq!(parse_staged_key(&line, kind), Some(line), "{kind:?}");
        }
    }

    /// ADR-028: empty text and a lone newline are no key.
    #[test]
    fn adr028_staged_key_refuses_empty_text() {
        for kind in [StagedKey::Composite, StagedKey::Ed25519] {
            assert_eq!(parse_staged_key(b"", kind), None, "{kind:?}");
            assert_eq!(parse_staged_key(b"\n", kind), None, "{kind:?}");
        }
    }

    /// ADR-028: a second line, a missing newline and a small-order ticket
    /// key are refused.
    #[test]
    fn adr028_staged_key_refuses_other_lines() {
        let line = ed25519_line();
        let mut twice = line.clone();
        twice.extend_from_slice(&line);
        let bare = line.strip_suffix(b"\n").unwrap();
        let mut zero = vec![b'0'; 64];
        zero.push(b'\n');
        for text in [twice.as_slice(), bare, zero.as_slice()] {
            assert_eq!(parse_staged_key(text, StagedKey::Ed25519), None);
        }
    }

    /// ADR-028: setup publishes a staged key of the expected kind at 0644.
    #[test]
    fn adr028_publish_key_accepts_each_staged_kind() {
        let root = scratch("staged-ok");
        for (kind, line) in [
            (StagedKey::Composite, composite_line()),
            (StagedKey::Ed25519, ed25519_line()),
        ] {
            let from = root.join("staged.pub");
            let to = root.join("published.pub");
            std::fs::write(&from, &line).unwrap();
            publish_key(&from, &to, kind).unwrap();
            assert_eq!(std::fs::read(&to).unwrap(), line, "{kind:?}");
            assert_eq!(mode(&to), 0o644, "{kind:?}");
            std::fs::remove_file(&from).unwrap();
            std::fs::remove_file(&to).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Rejects a symlink, hard link, directory or missing staging entry before publication.
    #[test]
    fn adr028_publish_key_refuses_a_linked_staging_entry() {
        let root = scratch("staged-link");
        let target = root.join("root-only.pub");
        std::fs::write(&target, composite_line()).unwrap();
        set_mode(&target, 0o600);
        let to = root.join("published.pub");
        let soft = root.join("soft.pub");
        std::os::unix::fs::symlink(&target, &soft).unwrap();
        let hard = root.join("hard.pub");
        std::fs::hard_link(&target, &hard).unwrap();
        let dir = root.join("dir.pub");
        std::fs::create_dir(&dir).unwrap();
        for from in [&soft, &hard, &dir] {
            let e = publish_key(from, &to, StagedKey::Composite).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{from:?}");
            assert!(!to.exists(), "{from:?} was published");
        }
        let e = publish_key(&root.join("none.pub"), &to, StagedKey::Composite).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028: a FIFO in the staging directory is refused at once. The
    /// open does not wait for a writer, so setup cannot hang on it.
    #[test]
    fn adr028_publish_key_refuses_a_fifo_without_waiting() {
        let root = scratch("staged-fifo");
        let fifo = root.join("fifo.pub");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let to = root.join("published.pub");
        let (tx, rx) = std::sync::mpsc::channel();
        let (from, dest) = (fifo.clone(), to.clone());
        std::thread::spawn(move || {
            let _ = tx.send(publish_key(&from, &dest, StagedKey::Ed25519).map_err(|e| e.kind()));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the open waited on the FIFO");
        assert_eq!(r, Err(std::io::ErrorKind::InvalidData));
        assert!(!to.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028: a staged file that is not one line of lowercase hex of
    /// the expected key, or is longer than one, is refused.
    #[test]
    fn adr028_publish_key_refuses_other_content() {
        let root = scratch("staged-content");
        let from = root.join("staged.pub");
        let to = root.join("published.pub");
        let composite = composite_line();
        let mut long = composite.clone();
        long.extend_from_slice(b"00\n");
        let mut upper = composite.clone();
        upper.make_ascii_uppercase();
        let no_newline = composite.strip_suffix(b"\n").unwrap().to_vec();
        let mut small_order = vec![b'0'; fstp_crypto::composite::PUBLIC_KEY_LEN * 2];
        small_order.push(b'\n');
        let mut small_ticket = vec![b'0'; fstp_crypto::sig::ED25519_PUBLIC_KEY_LEN * 2];
        small_ticket.push(b'\n');
        for (kind, bytes) in [
            (StagedKey::Composite, ed25519_line()),
            (StagedKey::Ed25519, composite.clone()),
            (StagedKey::Composite, long),
            (StagedKey::Composite, upper),
            (StagedKey::Composite, no_newline),
            (StagedKey::Composite, small_order),
            (StagedKey::Ed25519, small_ticket),
            (
                StagedKey::Ed25519,
                b"-----BEGIN PRIVATE KEY-----\n".to_vec(),
            ),
            (StagedKey::Ed25519, Vec::new()),
        ] {
            std::fs::write(&from, &bytes).unwrap();
            let e = publish_key(&from, &to, kind).unwrap_err();
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::InvalidData,
                "{kind:?} {} bytes",
                bytes.len()
            );
            assert!(!to.exists());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn adr028_setup_leaves_public_keys_readable() {
        let root = scratch("public");
        let src = root.join("src.pub");
        let key = composite_line();
        std::fs::write(&src, &key).unwrap();
        copy_public(&src, &root.join("anchor.pub"), StagedKey::Composite, "test").unwrap();
        assert_eq!(mode(&root.join("anchor.pub")), 0o644);
        assert_eq!(std::fs::read(root.join("anchor.pub")).unwrap(), key);

        let ticket = ed25519_line();
        std::fs::write(root.join("ticket.pub"), &ticket).unwrap();
        set_mode(&root.join("ticket.pub"), 0o600);
        std::fs::write(root.join("other.key"), b"secret").unwrap();
        set_mode(&root.join("other.key"), 0o600);
        open_public_keys(&root, "test").unwrap();
        assert_eq!(mode(&root.join("ticket.pub")), 0o644);
        assert_eq!(std::fs::read(root.join("ticket.pub")).unwrap(), ticket);
        assert_eq!(mode(&root.join("other.key")), 0o600);
        assert!(!root.join("vault-anchor.pub").exists());

        assert!(
            copy_public(
                &root.join("missing.pub"),
                &root.join("x.pub"),
                StagedKey::Composite,
                "test"
            )
            .is_err()
        );

        let public = root.join("public");
        std::fs::create_dir(&public).unwrap();
        set_mode(&public, 0o750);
        open_public_dir(&public).unwrap();
        assert_eq!(mode(&public), 0o755);
        open_public_dir(&public).unwrap();
        assert_eq!(mode(&public), 0o755);
        assert!(open_public_dir(&root.join("absent")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028 "Services": setup gives an existing cluster's server pair
    /// back to the database user before it starts the cluster, so a
    /// stopped cluster whose pair an earlier renewal left to root starts
    /// again. A failed ownership change stops setup before the start.
    #[test]
    fn adr028_setup_repairs_server_tls_before_starting_a_cluster() {
        let root = scratch("start-cluster");
        let layout = layout_in(&root, "systemd");
        let tls = layout.pg_data(Cluster::App).join("tls");
        std::fs::create_dir_all(&tls).unwrap();
        let steps = std::cell::RefCell::new(Vec::new());
        start_cluster(
            &layout,
            Cluster::App,
            |cmd| {
                let arg = cmd.get_args().last().map(std::ffi::OsStr::to_owned);
                steps
                    .borrow_mut()
                    .push(format!("{:?} {arg:?}", cmd.get_program()));
                Ok(())
            },
            || {
                steps.borrow_mut().push("start".to_owned());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            steps.into_inner(),
            [
                format!("\"chown\" {:?}", Some(tls.as_os_str())),
                "start".to_owned()
            ]
        );
        let r = start_cluster(
            &layout,
            Cluster::App,
            |_| Err(crate::svc::RunFail::Exit("chown".into(), Some(1))),
            || panic!("started before the repair"),
        );
        assert!(matches!(r, Err(Fail::Step("databases", _))), "{r:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028: a public key file from an earlier setup that is not a
    /// valid key of its kind stays private, and setup names it. A ticket
    /// key of small order, a private key and a one-byte file all count.
    #[test]
    fn adr028_setup_keeps_a_malformed_public_key_private() {
        let mut small_order = vec![b'0'; fstp_crypto::sig::ED25519_PUBLIC_KEY_LEN * 2];
        small_order.push(b'\n');
        for (name, bytes) in [
            ("ticket.pub", b"t".to_vec()),
            ("ticket.pub", small_order),
            (
                "anchor.pub",
                b"-----BEGIN PRIVATE KEY-----\nMC4C\n".to_vec(),
            ),
            ("vault-anchor.pub", ed25519_line()),
        ] {
            let root = scratch("public-bad");
            let path = root.join(name);
            std::fs::write(&path, &bytes).unwrap();
            set_mode(&path, 0o600);
            match open_public_keys(&root, "test") {
                Err(Fail::BadPublicKey(p)) => assert_eq!(p, path, "{name}"),
                other => panic!("{name}: {other:?}"),
            }
            assert_eq!(mode(&path), 0o600, "{name}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// ADR-028: a renewal whose ownership repair fails keeps the old
    /// server digest active. The retry repairs the pair, makes the new
    /// digest active and restarts both database clusters.
    #[test]
    fn adr028_renew_retry_after_a_failed_repair_restarts_the_databases() {
        let root = scratch("renew-retry");
        let layout = layout_in(&root, "systemd");
        let tls = layout.pg_data(Cluster::App).join("tls");
        std::fs::create_dir_all(&tls).unwrap();
        std::fs::create_dir_all(layout.admin_dir()).unwrap();
        let ca = Ca::open_or_create(&root.join("ca"), "app-db").unwrap();
        let state_file = layout.admin_dir().join("state");
        let old = "ab".repeat(32);
        let mut state = State::load(&state_file).unwrap();
        state.set("server-spki.app", &old).unwrap();

        let r = server_tls(&layout, &mut state, Cluster::App, &ca, "renew", |_| {
            Err(crate::svc::RunFail::Exit("chown".into(), Some(1)))
        });
        assert!(matches!(r, Err(Fail::Step("renew", _))), "{r:?}");
        assert!(tls.join("server.pem").is_file());
        assert_eq!(state.get("server-spki.app"), Some(old.as_str()));

        let mut state = State::load(&state_file).unwrap();
        let before = state.get("server-spki.app").map(str::to_owned);
        assert_eq!(before.as_deref(), Some(old.as_str()));
        let new = state.get("server-spki-pending.app").unwrap().to_owned();
        let ran = std::cell::RefCell::new(Vec::new());
        server_tls(&layout, &mut state, Cluster::App, &ca, "renew", |cmd| {
            ran.borrow_mut().push(cmd.get_program().to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(ran.into_inner(), [std::ffi::OsString::from("chown")]);
        let after = state.get("server-spki.app").map(str::to_owned);
        assert_eq!(after.as_deref(), Some(new.as_str()));
        assert_ne!(after, before);
        assert_eq!(state.get("server-spki-pending.app"), None);

        let restarts: Vec<String> = crate::ops::renew_restarts(&layout, false, after != before)
            .into_iter()
            .map(|s| s.name)
            .collect();
        for c in Cluster::ALL {
            assert!(
                restarts.contains(&crate::pg::service(&layout, c).name),
                "{restarts:?}"
            );
        }
        assert!(crate::ops::renew_restarts(&layout, false, false).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A layout under `root` whose state holds both server digests, so
    /// [`facts`] reaches the public keys.
    fn facts_layout(root: &Path) -> (Layout, State) {
        let layout = layout_in(root, "direct");
        std::fs::create_dir_all(layout.admin_dir()).unwrap();
        std::fs::create_dir_all(layout.public_dir()).unwrap();
        let mut state = State::load(&layout.admin_dir().join("state")).unwrap();
        for c in Cluster::ALL {
            state
                .set(&format!("server-spki.{}", c.name()), &"ab".repeat(32))
                .unwrap();
        }
        (layout, state)
    }

    /// ADR-028: the configuration files take the receipt and ticket keys
    /// only once they read as valid keys. A private line, a small-order
    /// ticket key, a link or a FIFO stops setup and renewal with the
    /// file's path, and no configuration file is written.
    #[test]
    fn adr028_configs_never_take_an_invalid_public_key() {
        let mut small_order = vec![b'0'; fstp_crypto::sig::ED25519_PUBLIC_KEY_LEN * 2];
        small_order.push(b'\n');
        for (name, entry) in [
            ("ticket.pub", "private"),
            ("ticket.pub", "small"),
            ("ticket.pub", "link"),
            ("receipt.pub", "private"),
            ("receipt.pub", "link"),
            ("receipt.pub", "fifo"),
        ] {
            let root = scratch("facts-bad");
            let (layout, state) = facts_layout(&root);
            let path = layout.public_dir().join(name);
            match entry {
                "private" => {
                    std::fs::write(&path, b"secret-password-1\n").unwrap();
                    set_mode(&path, 0o600);
                }
                "small" => std::fs::write(&path, &small_order).unwrap(),
                "link" => {
                    let target = root.join("target.pub");
                    let line = if name == "ticket.pub" {
                        ed25519_line()
                    } else {
                        composite_line()
                    };
                    std::fs::write(&target, line).unwrap();
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
                _ => {
                    let made = std::process::Command::new("mkfifo")
                        .arg(&path)
                        .status()
                        .unwrap();
                    assert!(made.success());
                }
            }
            let cfg = layout.config_file("cell");
            std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
            std::fs::write(&cfg, b"before").unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let l = layout.clone();
            std::thread::spawn(move || {
                let r = facts(&l, &state, [7; 16]).and_then(|f| write_configs(&l, &f));
                let _ = tx.send(r);
            });
            let r = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("{name} {entry}: waited"));
            match r {
                Err(Fail::BadPublicKey(p)) => assert_eq!(p, path, "{name} {entry}"),
                other => panic!("{name} {entry}: {other:?}"),
            }
            assert_eq!(std::fs::read(&cfg).unwrap(), b"before", "{name} {entry}");
            assert!(!layout.config_file("vault").exists(), "{name} {entry}");
            assert!(
                !layout.creds("cell").join("witness-receipt-keys").exists(),
                "{name} {entry}"
            );
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// ADR-028: valid receipt and ticket keys reach the facts as their hex
    /// lines, and a key that does not exist yet is left out.
    #[test]
    fn adr028_facts_take_valid_public_keys() {
        let root = scratch("facts-good");
        let (layout, state) = facts_layout(&root);
        let f = facts(&layout, &state, [7; 16]).unwrap();
        assert!(f.receipt_keys.is_empty());
        assert_eq!(f.ticket_key, None);

        let receipt = composite_line();
        let ticket = ed25519_line();
        std::fs::write(layout.public_dir().join("receipt.pub"), &receipt).unwrap();
        std::fs::write(layout.public_dir().join("ticket.pub"), &ticket).unwrap();
        let f = facts(&layout, &state, [7; 16]).unwrap();
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap().trim_end().to_owned();
        assert_eq!(f.receipt_keys, vec![text(&receipt)]);
        assert_eq!(f.ticket_key, Some(text(&ticket)));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028 record of lane `m10/backup-followups`, row "Snapshot key
    /// upgrade": `setup` restarts the cell or the vault only while its
    /// credentials directory holds a version 1 snapshot key file. A
    /// version 2 file, a missing one and another service's magic do not
    /// count.
    #[test]
    fn adr012_bf_setup_restarts_a_service_with_a_version_1_snapshot_key() {
        let root = std::env::temp_dir().join(format!("fstp-admin-bf-{}", random_hex(8).unwrap()));
        let text = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct","paths":{{"etc":"{0}/etc","state":"{0}/state","bin":"{0}/bin","pg_bin":"/usr/lib/postgresql/16/bin"}}}}"#,
            root.display()
        );
        let layout = Layout::new(crate::config::decode(text.as_bytes()).unwrap());
        for (service, name, v1, v2) in [
            (
                "cell",
                "cell-snapshot.key",
                &b"fstp-cell-snapshots-v1"[..],
                &b"fstp-cell-snapshots-v2"[..],
            ),
            (
                "vault",
                "vault-snapshot.key",
                b"fstp-vault-snapshot-v1",
                b"fstp-vault-snapshot-v2",
            ),
        ] {
            let dir = layout.creds(service);
            std::fs::create_dir_all(&dir).unwrap();
            assert!(!snapshot_key_v1(&layout, service));
            std::fs::write(dir.join(name), [v1, &[0; 40][..]].concat()).unwrap();
            assert!(snapshot_key_v1(&layout, service));
            std::fs::write(dir.join(name), [v2, &[0; 40][..]].concat()).unwrap();
            assert!(!snapshot_key_v1(&layout, service));
        }
        std::fs::write(
            layout.creds("cell").join("cell-snapshot.key"),
            b"fstp-vault-snapshot-v1",
        )
        .unwrap();
        assert!(!snapshot_key_v1(&layout, "cell"));
        assert!(!snapshot_key_v1(&layout, "witness"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
