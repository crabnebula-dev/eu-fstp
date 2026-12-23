//! The day-to-day commands: backups, restore, the off-host key copy,
//! certificate renewal, start and stop (ADR-028).

use std::path::{Path, PathBuf};
use std::process::Command;

use fstp_pki::cert::CertKind;

use crate::config::Services;
use crate::fail::{Cause, Fail, KeyCopyEnd, TimeRefusal};
use crate::layout::{Cluster, Entry, Layout};
use crate::pki::{Leaf, random_hex, write_pair};
use crate::say::{Part, out};
use crate::setup::Cas;
use crate::stack;
use crate::state::{State, write_atomic};
use crate::svc::{Manager, RunFail, run_logged, run_ok};

/// The replication role of every cluster (ADR-005, `HBA_REPLICATION_LINE`).
pub const REPL_ROLE: &str = "fstp_repl";

/// The backup agent's key file (ADR-012 record of lane L10).
const KEY_FILE: &str = "cluster-backup.key";
/// The backup agent's writer key (ADR-012 record of lane m10/backup-format).
const WRITER_FILE: &str = "cluster-backup-writer.key";

fn io(step: &'static str) -> impl Fn(std::io::Error) -> Fail {
    move |_| Fail::Step(step, Cause::Io)
}

pub(crate) fn backup_env(layout: &Layout, c: Cluster) -> (&'static str, PathBuf) {
    (
        "FSTP_BACKUP_CONFIG",
        layout.config_file(&format!("backup-{}", c.name())),
    )
}

/// Issues the replication certificate in `dir` when it is missing or near
/// its end. Returns whether it issued one.
fn issue_repl(dir: &Path, ca: &crate::pki::Ca, step: &'static str) -> Result<bool, Fail> {
    if !crate::pki::needs_issue(&dir.join("repl.pem")) {
        return Ok(false);
    }
    let i = ca
        .issue(&Leaf {
            cn: REPL_ROLE,
            ou: None,
            kind: CertKind::Client,
            dns: &[],
            ips: &[],
        })
        .map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
    write_pair(dir, "repl.pem", "repl.key", &i).map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
    Ok(true)
}

/// Gives the backup credentials `dir` to `root:postgres` with the
/// directory at 0750, in systemd mode.
fn own_backup_creds(
    layout: &Layout,
    m: &Manager,
    dir: &Path,
    step: &'static str,
) -> Result<(), Fail> {
    if layout.cfg.services == Services::Systemd {
        // archive_command runs as postgres: it reads the object store
        // keys and the key file, never the replication login.
        let mut g = Command::new("chown");
        g.arg("-R").arg("root:postgres").arg(dir);
        run_ok(&mut g, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
        let mut d = Command::new("chmod");
        d.arg("0750").arg(dir);
        run_ok(&mut d, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
    }
    Ok(())
}

/// Renews the database agent's superuser login and the replication
/// certificate of each cluster. The agent and `pg_basebackup` read them
/// at each run, so nothing restarts. Returns whether a login changed.
fn renew_job_logins(
    layout: &Layout,
    m: &Manager,
    cas: &[(Cluster, &crate::pki::Ca)],
) -> Result<bool, Fail> {
    let step = "renew";
    let mut changed = false;
    for (c, ca) in cas {
        let agent = layout.creds(&format!("pgagent-{}", c.name()));
        if agent.is_dir() && layout.pg_dir(*c).is_dir() {
            changed |=
                crate::pg::sync_agent_login(layout, *c).map_err(|e| Fail::Step(step, e.into()))?;
        }
        let backup = layout.creds(&format!("backup-{}", c.name()));
        if layout.cfg.backup.is_some() && backup.is_dir() && issue_repl(&backup, ca, step)? {
            own_backup_creds(layout, m, &backup, step)?;
            changed = true;
        }
    }
    Ok(changed)
}

/// Sets up the backup agent of each cluster when the configuration names
/// an object store. `None` when it names none.
///
/// # Errors
///
/// [`Fail::Step`] naming the part that failed.
pub fn setup_backups(
    layout: &Layout,
    m: &Manager,
    state: &mut State,
    cas: &Cas,
) -> Result<Option<bool>, Fail> {
    let Some(b) = layout.cfg.backup.clone() else {
        return Ok(None);
    };
    let step = "backups";
    let mut did = false;
    let mut restarted = false;
    for (c, ca) in [(Cluster::App, &cas.app_db), (Cluster::Vault, &cas.vault_db)] {
        let dir = layout.creds(&format!("backup-{}", c.name()));
        std::fs::create_dir_all(&dir).map_err(io(step))?;
        std::fs::create_dir_all(layout.backup_state(c)).map_err(io(step))?;
        // ADR-012 record of lane m10/backup-format: store `n` from 1 takes
        // `s3-<n>-access-key-id` and `s3-<n>-secret-access-key`.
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
            write_atomic(&dir.join(to), &bytes, 0o640).map_err(io(step))?;
        }
        write_atomic(&dir.join("db-ca.pem"), &ca.pem, 0o600).map_err(io(step))?;
        issue_repl(&dir, ca, step)?;
        let password = match std::fs::read_to_string(dir.join("repl.password")) {
            Ok(p) if !p.trim().is_empty() => p.trim().to_owned(),
            _ => {
                let p = random_hex(24).map_err(|e| Fail::Step(step, Cause::Pki(e)))?;
                write_atomic(&dir.join("repl.password"), p.as_bytes(), 0o600).map_err(io(step))?;
                p
            }
        };
        crate::pg::psql(
            layout,
            c,
            "postgres",
            &format!(
                "DO $$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{REPL_ROLE}') THEN \
                 CREATE ROLE {REPL_ROLE} LOGIN REPLICATION PASSWORD '{password}'; \
                 ELSE ALTER ROLE {REPL_ROLE} LOGIN REPLICATION PASSWORD '{password}'; END IF; END$$;\n"
            ),
            "the login roles",
        )
        .map_err(|e| Fail::Step(step, e.into()))?;
        let id = match state.get(&format!("cluster.{}", c.name())) {
            Some(id) => id.to_owned(),
            None => return Err(Fail::Step(step, Cause::Io)),
        };
        if let Some(text) = crate::render::backup(layout, c, &id) {
            write_atomic(&backup_env(layout, c).1, text.as_bytes(), 0o644).map_err(io(step))?;
        }
        own_backup_creds(layout, m, &dir, step)?;
        // ADR-012 record of lane m10/backup-format: the key file is bound
        // to the agent's writer key. A key file from before that lane has
        // no writer key, so `upgrade-keys` binds one, and a base backup
        // follows at once, so a restore never needs an older container.
        let mut fresh_base = false;
        if !dir.join(KEY_FILE).is_file() {
            let mut cmd = Command::new(layout.bin("fstp-backup"));
            let (k, v) = backup_env(layout, c);
            cmd.env(k, v).arg("init-keys");
            run_ok(&mut cmd, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
            did = true;
        } else if !dir.join(WRITER_FILE).is_file() {
            let mut cmd = Command::new(layout.bin("fstp-backup"));
            let (k, v) = backup_env(layout, c);
            cmd.env(k, v).arg("upgrade-keys");
            run_ok(&mut cmd, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
            fresh_base = true;
            did = true;
        }
        // ADR-012 record of lane m10/key-pin-reason: `init-keys` and
        // `upgrade-keys` pin the key file themselves. `pin-key` runs at every
        // setup and pins only when no pin exists (ADR-012 "Decisions of
        // 2026-12-21", item 5).
        pin_key(layout, m, c);
        own_key_files(layout, m, c, step)?;
        if crate::pg::enable_archive(layout, c, &backup_env(layout, c).1)
            .map_err(|e| Fail::Step(step, e.into()))?
        {
            let s = crate::pg::service(layout, c);
            m.stop(&s).map_err(|e| Fail::Step(step, e.into()))?;
            m.ensure(&s).map_err(|e| Fail::Step(step, e.into()))?;
            did = true;
            restarted = true;
        }
        if fresh_base {
            let mut cmd = Command::new(layout.bin("fstp-backup"));
            let (k, v) = backup_env(layout, c);
            cmd.env(k, v).arg("base-backup");
            run_ok(&mut cmd, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
            out(&[
                Part::T("  done     a fresh base backup of the "),
                Part::T(c.name()),
                Part::T(" database in the new backup format"),
            ]);
        }
        // ADR-012 record of lane m10/backup-followups: the second custodian
        // reads the version 2 key file from the stores.
        publish_key_if_owed(layout, m, c);
    }
    // ADR-012 record of lane m10/backup-followups, row "Database restart":
    // the services that held connections to a restarted cluster start
    // again, so the cell's store and the vault's keys login are fresh.
    if restarted {
        restart_database_clients(layout, m).map_err(|e| Fail::Step(step, e.into()))?;
    }
    m.timer(
        "fstp-admin-backup",
        &layout.bin("fstp-admin"),
        "backup",
        "*-*-* 02:30:00",
    )
    .map_err(|e| Fail::Step(step, e.into()))?;
    // ADR-012 record of lane m10/backup-health: the monthly restore drill,
    // after the backup at 02:30 and the renewal at 03:30.
    m.timer(
        "fstp-admin-drill",
        &layout.bin("fstp-admin"),
        "drill",
        "*-*-01 04:30:00",
    )
    .map_err(|e| Fail::Step(step, e.into()))?;
    // ADR-012 record of lane m10/witness-copy: the witness store leaves
    // the host every minute, and once now. A failed first run is reported
    // and does not stop setup: status shows it, and the timer tries again.
    m.timer_with_delay(
        "fstp-admin-witness-copy",
        &layout.bin("fstp-admin"),
        "witness-copy",
        "*-*-* *:*:00",
        0,
    )
    .map_err(|e| Fail::Step(step, e.into()))?;
    if let Err(e) = crate::witness::copy(layout) {
        crate::fail::report(&e);
    }
    Ok(Some(did))
}

/// The services that hold connections to the two database clusters, in
/// start order: the vault, the cell, and the edge, whose unit requires the
/// cell (ADR-012 record of lane m10/backup-followups, row "Database
/// restart").
#[must_use]
pub fn database_clients(layout: &Layout) -> Vec<crate::svc::Service> {
    vec![
        stack::vault(layout),
        stack::cell(layout),
        stack::edge(layout),
    ]
}

/// Stops and starts every service of [`database_clients`] after a
/// database cluster restarted under it. The cell's store does not
/// reconnect, so without this every key record, and with it every
/// keystore snapshot and erasure step 5, failed until the next start. On
/// a systemd host the stop of a cluster already stopped the units that
/// require it, and only this starts them again.
fn restart_database_clients(layout: &Layout, m: &Manager) -> Result<(), RunFail> {
    let services = database_clients(layout);
    for s in services.iter().rev() {
        m.stop(s)?;
    }
    for s in &services {
        m.ensure(s)?;
    }
    out(&[Part::T(
        "  done     restarted the vault and the cell after the database restart",
    )]);
    Ok(())
}

/// `fstp-admin backup`: a base backup of both clusters now.
///
/// # Errors
///
/// [`Fail::Waits`] without an object store, [`Fail::Step`] when a backup
/// fails.
pub fn backup(layout: &Layout) -> Result<(), Fail> {
    if layout.cfg.backup.is_none() {
        return Err(Fail::Waits(
            "backups need \"backup\" in the configuration file, then fstp-admin setup",
        ));
    }
    let m = Manager::new(layout);
    for c in Cluster::ALL {
        let mut cmd = Command::new(layout.bin("fstp-backup"));
        let (k, v) = backup_env(layout, c);
        cmd.env(k, v).arg("base-backup");
        run_ok(&mut cmd, &m.log()).map_err(|e| backup_fail(c, e))?;
        out(&[
            Part::T("  done     base backup of the "),
            Part::T(c.name()),
            Part::T(" database"),
        ]);
        publish_key_if_owed(layout, &m, c);
    }
    Ok(())
}

/// Gives both backup key files of `c` to `root:postgres` with mode 0640
/// on a systemd host: `archive_command` runs as postgres and signs with
/// the writer key.
fn own_key_files(layout: &Layout, m: &Manager, c: Cluster, step: &'static str) -> Result<(), Fail> {
    if layout.cfg.services != Services::Systemd {
        return Ok(());
    }
    let dir = layout.creds(&format!("backup-{}", c.name()));
    for name in [KEY_FILE, WRITER_FILE] {
        let mut g = Command::new("chown");
        g.arg("root:postgres").arg(dir.join(name));
        run_ok(&mut g, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
        let mut g = Command::new("chmod");
        g.arg("0640").arg(dir.join(name));
        run_ok(&mut g, &m.log()).map_err(|e| Fail::Step(step, e.into()))?;
    }
    Ok(())
}

/// The step name of `fstp-admin rekey-backup`.
const REKEY: &str = "new backup keys";

/// Moves both backup key files of `c` into a new folder beside them,
/// `retired-<time>`, the time `at` in UTC, and returns that folder
/// (ADR-012 "Decisions of 2026-12-21", item 6). The folder is made with
/// mode 0700 and must not exist. A key file from before lane
/// m10/backup-format has no writer key, so only the key file moves.
///
/// # Errors
///
/// [`Fail::Waits`] without a key file, and [`Fail::Step`] when the folder
/// exists or a move fails. A failed move of the writer key puts the key
/// file back.
pub fn retire_keys(layout: &Layout, c: Cluster, at: u64) -> Result<PathBuf, Fail> {
    use std::os::unix::fs::DirBuilderExt as _;
    let dir = layout.creds(&format!("backup-{}", c.name()));
    let key = dir.join(KEY_FILE);
    if !key.is_file() {
        return Err(Fail::Waits(
            "this database has no backup key files yet, so fstp-admin setup makes the first ones",
        ));
    }
    let folder = dir.join(format!(
        "retired-{}",
        crate::pitr::format_time(at).replace(':', "-")
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(io(REKEY))?;
    std::fs::rename(&key, folder.join(KEY_FILE)).map_err(io(REKEY))?;
    let writer = dir.join(WRITER_FILE);
    if writer.is_file()
        && let Err(e) = std::fs::rename(&writer, folder.join(WRITER_FILE))
    {
        let _ = std::fs::rename(folder.join(KEY_FILE), &key);
        return Err(io(REKEY)(e));
    }
    Ok(folder)
}

/// Undoes [`retire_keys`]: removes any new key file of `c` that a failed
/// `init-keys` left, moves the old ones back from `folder`, and removes
/// the emptied folder.
fn unretire_keys(layout: &Layout, c: Cluster, folder: &Path) -> Result<(), Fail> {
    let dir = layout.creds(&format!("backup-{}", c.name()));
    for name in [KEY_FILE, WRITER_FILE] {
        let old = folder.join(name);
        if !old.is_file() {
            continue;
        }
        match std::fs::remove_file(dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(REKEY)(e)),
            Ok(()) | Err(_) => {}
        }
        std::fs::rename(&old, dir.join(name)).map_err(io(REKEY))?;
    }
    std::fs::remove_dir(folder).map_err(io(REKEY))
}

/// `fstp-admin rekey-backup <cluster>`: new backup keys for one database
/// after a deliberate change (ADR-012 "Decisions of 2026-12-21", item 6,
/// decided by Daniel on 2026-12-21, option c). It moves the old key files
/// into a dated folder beside them, makes new keys and their pin with
/// `fstp-backup init-keys`, takes a base backup under them, and sends the
/// custodian's copy of the new key file. A restore never looks in the
/// folder: to restore a backup made before, the operator puts the old
/// files back by hand.
///
/// # Errors
///
/// [`Fail::Waits`] without backups or key files, and the failure of the
/// step that failed. A failed `init-keys` puts the old key files back;
/// after it, the old key files stay in their folder.
pub fn rekey_backup(layout: &Layout, c: Cluster) -> Result<(), Fail> {
    if layout.cfg.backup.is_none() {
        return Err(Fail::Waits(
            "backups need \"backup\" in the configuration file, then fstp-admin setup",
        ));
    }
    let m = Manager::new(layout);
    let now = u64::try_from(crate::pki::now()).map_err(|_| Fail::Step(REKEY, Cause::Io))?;
    let folder = retire_keys(layout, c, now)?;
    out(&[
        Part::T("  done     the old backup keys of the "),
        Part::T(c.name()),
        Part::T(" database moved to "),
        Part::P(&folder),
    ]);
    let mut cmd = Command::new(layout.bin("fstp-backup"));
    let (k, v) = backup_env(layout, c);
    cmd.env(k, v).arg("init-keys");
    if let Err(e) = run_ok(&mut cmd, &m.log()) {
        // `init-keys` writes the pin last, so the old pin still stands and
        // the old pair is the one the backup agent must go on with.
        match unretire_keys(layout, c, &folder) {
            Ok(()) => out(&[Part::T(
                "  The old backup keys are back in place, so backups go on with them.",
            )]),
            Err(_) => out(&[
                Part::T("  The old backup keys are still in "),
                Part::P(&folder),
                Part::T(". Move both files back beside it before the next backup."),
            ]),
        }
        return Err(Fail::Step(REKEY, e.into()));
    }
    own_key_files(layout, &m, c, REKEY)?;
    out(&[
        Part::T("  done     new backup keys of the "),
        Part::T(c.name()),
        Part::T(" database, pinned"),
    ]);
    let mut cmd = Command::new(layout.bin("fstp-backup"));
    let (k, v) = backup_env(layout, c);
    cmd.env(k, v).arg("base-backup");
    run_ok(&mut cmd, &m.log()).map_err(|e| backup_fail(c, e))?;
    out(&[
        Part::T("  done     base backup of the "),
        Part::T(c.name()),
        Part::T(" database under the new keys"),
    ]);
    // The new keys and their base backup stay when the custodian's copy
    // fails, so the folder notes come first and the failure ends the run.
    let published = publish_owed_key(layout, &m, c);
    out(&[
        Part::T("Keep "),
        Part::P(&folder),
        Part::T(
            " until every backup made before now has passed its retention. Only those old keys open them. To restore one, put both files back beside it first, and the new ones back after.",
        ),
    ]);
    out(&[Part::T(
        "If a second custodian holds this database's backups, its escrow opens the old keys only. Make a new escrow with steps 3 to 5 of the key ceremony in docs/guide/production-reference.md.",
    )]);
    if published.is_err() {
        out(&[Part::T(OWED_AGAIN)]);
    }
    published
}

/// The mark of the key file last published for the second custodian, in
/// the agent's state directory (ADR-012 record of lane
/// m10/backup-followups, row "Publishing").
const PUBLISHED_MARK: &str = "key-published";

/// Whether the copy of `c`'s backup key file for the second custodian is
/// owed: the key file exists and the agent's `key-published` mark does
/// not hold its SHA-256 (ADR-012 record of lane m10/backup-followups, row
/// "Owed").
#[must_use]
pub fn key_copy_owed(layout: &Layout, c: Cluster) -> bool {
    let Ok(key) = std::fs::read(layout.creds(&format!("backup-{}", c.name())).join(KEY_FILE))
    else {
        return false;
    };
    let want = format!("{}\n", crate::pki::hex(&fstp_crypto::sha256(&key)));
    std::fs::read_to_string(layout.backup_state(c).join(PUBLISHED_MARK)).map_or(true, |m| m != want)
}

/// The pin of the backup key file, in the agent's state directory (ADR-012
/// record of lane m10/key-pin-reason, row "Where the pin lives").
const KEY_PIN: &str = "key-pin";

/// What the pin of a cluster's backup key file says (ADR-012 record of
/// lane m10/key-pin-reason, F-044, TH-51).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyPin {
    /// No key file yet, or backups are not configured.
    #[default]
    NoKey,
    /// The pin names the key file.
    Pinned,
    /// A key file without a pin: `fstp-admin setup` pins it.
    Missing,
    /// The pin names another file, or does not decode: `fstp-backup`
    /// refuses to seal.
    Changed,
}

impl KeyPin {
    /// The worse of two.
    #[must_use]
    pub fn worse(self, other: KeyPin) -> KeyPin {
        let rank = |k: KeyPin| match k {
            KeyPin::NoKey => 0,
            KeyPin::Pinned => 1,
            KeyPin::Missing => 2,
            KeyPin::Changed => 3,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// What the pin of `c`'s backup key file says. `fstp-backup` writes the
/// pin; this reads it as the agent does, as the SHA-256 of the key file
/// in 64 lowercase hex digits and a line feed.
#[must_use]
pub fn key_pin(layout: &Layout, c: Cluster) -> KeyPin {
    let Ok(key) = std::fs::read(layout.creds(&format!("backup-{}", c.name())).join(KEY_FILE))
    else {
        return KeyPin::NoKey;
    };
    let want = format!("{}\n", crate::pki::hex(&fstp_crypto::sha256(&key)));
    match std::fs::read(layout.backup_state(c).join(KEY_PIN)) {
        Ok(pin) if pin == want.as_bytes() => KeyPin::Pinned,
        Ok(_) => KeyPin::Changed,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => KeyPin::Missing,
        Err(_) => KeyPin::Changed,
    }
}

/// The exit status of `fstp-backup` for a key file its pin does not name.
pub const KEY_PIN_DIFFERS: i32 = 6;
/// The exit status of `fstp-backup` for a key file without a pin.
pub const KEY_PIN_MISSING: i32 = 7;

/// The failure of a base backup of `c` that ended with `e`: status 6 and
/// 7 are the plain refusals of the key pin (ADR-012 record of lane
/// m10/key-pin-reason, row "Operator side").
#[must_use]
pub fn backup_fail(c: Cluster, e: RunFail) -> Fail {
    match e {
        RunFail::Exit(_, Some(KEY_PIN_DIFFERS)) => Fail::BackupKey(c.name(), KeyPin::Changed),
        RunFail::Exit(_, Some(KEY_PIN_MISSING)) => Fail::BackupKey(c.name(), KeyPin::Missing),
        e => Fail::Step("backup", e.into()),
    }
}

/// Pins `c`'s backup key file with `fstp-backup pin-key` when no pin
/// exists (ADR-012 record of lane m10/key-pin-reason, row "Hosts set up
/// before this lane"). A refusal is reported and does not stop setup:
/// the agent refuses to seal, and `status` names it.
fn pin_key(layout: &Layout, m: &Manager, c: Cluster) {
    let mut cmd = Command::new(layout.bin("fstp-backup"));
    let (k, v) = backup_env(layout, c);
    cmd.env(k, v).arg("pin-key");
    match run_ok(&mut cmd, &m.log()) {
        Ok(()) => {}
        Err(RunFail::Exit(_, Some(KEY_PIN_DIFFERS))) => {
            crate::fail::report(&Fail::BackupKey(c.name(), KeyPin::Changed));
        }
        Err(e) => crate::fail::report(&Fail::Step("backup key pin", e.into())),
    }
}

/// Sends the copy of `c`'s backup key file for the second custodian with
/// `fstp-backup publish-key` when it is owed. A failure is reported and
/// does not fail the caller: the copy stays owed, and `status` names it
/// (ADR-028 record of lane `m10/backup-followups`, row "The custodian's
/// key copy").
fn publish_key_if_owed(layout: &Layout, m: &Manager, c: Cluster) {
    if let Err(e) = publish_owed_key(layout, m, c) {
        crate::fail::report(&e);
        out(&[Part::T(OWED_AGAIN)]);
    }
}

/// What the operator reads when the custodian's key copy failed.
const OWED_AGAIN: &str = "  The copy stays owed. fstp-admin backup sends it again.";

/// Sends the custodian's copy of the key file of `c` when it is owed,
/// and says so. A failed upload is the error; the copy stays owed.
fn publish_owed_key(layout: &Layout, m: &Manager, c: Cluster) -> Result<(), Fail> {
    if !key_copy_owed(layout, c) {
        return Ok(());
    }
    let mut cmd = Command::new(layout.bin("fstp-backup"));
    let (k, v) = backup_env(layout, c);
    cmd.env(k, v).arg("publish-key");
    run_ok(&mut cmd, &m.log()).map_err(|e| Fail::Step("custodian key copy", e.into()))?;
    out(&[
        Part::T("  done     the backup key copy of the "),
        Part::T(c.name()),
        Part::T(" database for the custodian"),
    ]);
    Ok(())
}

/// The time of the newest base backup of `c`, from the agent's index.
#[must_use]
pub fn last_backup(layout: &Layout, c: Cluster) -> Option<i64> {
    let text = std::fs::read_to_string(layout.backup_state(c).join("base-backups.index")).ok()?;
    let line = text.lines().last()?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// The exit status of `fstp-backup restore` when the archive holds no
/// change after the target (ADR-012 record of lane `m10/backup-pitr`).
pub const ARCHIVE_ENDS_FIRST: i32 = 3;

/// How long a restored cluster may take to replay and promote.
const PROMOTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// The completion times of the base backups of `c`, from the agent's
/// index, in line order.
#[must_use]
pub fn backup_times(layout: &Layout, c: Cluster) -> Vec<u64> {
    std::fs::read_to_string(layout.backup_state(c).join("base-backups.index"))
        .map(|t| crate::pitr::index_times(&t))
        .unwrap_or_default()
}

/// Checks the target `t` against the clock and the base backups of both
/// clusters (ADR-028 record of lane `m10/backup-pitr`, row "Refusals").
///
/// # Errors
///
/// [`Fail::Time`] with the reason.
pub fn check_target(layout: &Layout, t: u64, now: u64) -> Result<(), Fail> {
    if t > now {
        return Err(Fail::Time(TimeRefusal::Future));
    }
    // Each cluster needs a base backup that finished before the target,
    // so the oldest usable time is the later of the two oldest backups.
    let mut first_ok = 0u64;
    for c in Cluster::ALL {
        let Some(oldest) = backup_times(layout, c).into_iter().min() else {
            return Err(Fail::Time(TimeRefusal::NoBackup));
        };
        first_ok = first_ok.max(oldest.saturating_add(1));
    }
    if t < first_ok {
        return Err(Fail::Time(TimeRefusal::BeforeOldest(first_ok)));
    }
    Ok(())
}

/// Prints the window a restore to `t` loses and what the witness makes of
/// it, and asks for `yes` (ADR-012 record of lane `m10/backup-pitr`, "What
/// a restored cell does at the witness").
fn confirm_loss(t: u64, now: u64) -> Result<(), Fail> {
    let (from, to) = (crate::pitr::format_time(t), crate::pitr::format_time(now));
    out(&[
        Part::T("Restoring to "),
        Part::Name(&from),
        Part::T(" loses every change from then until now, "),
        Part::Name(&to),
        Part::T(", in both databases."),
    ]);
    out(&[Part::T(
        "The audit witness holds receipts for the entries of that window. fstp-admin declares the restore at the witness, so the cell and the vault start again.",
    )]);
    out(&[Part::T(
        "The lost window stays in the audit log. Tenant admins see it on the System page and are asked to acknowledge it.",
    )]);
    out(&[Part::T(
        "Both databases are restored, or neither, and the current ones are kept beside them.",
    )]);
    match crate::say::ask("Type yes to go on: ").as_deref() {
        Some("yes") => Ok(()),
        _ => Err(Fail::Time(TimeRefusal::NotConfirmed)),
    }
}

/// Waits until cluster `c` has finished its recovery and promoted, then
/// resets the recovery settings, so no later standby inherits them
/// (ADR-028 record of lane `m10/backup-pitr`, row "Start").
fn await_promotion(layout: &Layout, c: Cluster) -> Result<(), Fail> {
    let begun = std::time::Instant::now();
    loop {
        match crate::pg::psql(
            layout,
            c,
            "postgres",
            "SELECT pg_is_in_recovery();\n",
            "the recovery check",
        ) {
            Ok(s) if s == "f" => break,
            _ if begun.elapsed() > PROMOTION_TIMEOUT => {
                return Err(Fail::Step(
                    "restore",
                    Cause::Run(RunFail::NotReady(crate::pg::service(layout, c).name)),
                ));
            }
            _ => std::thread::sleep(std::time::Duration::from_secs(5)),
        }
    }
    crate::pg::psql(
        layout,
        c,
        "postgres",
        "ALTER SYSTEM RESET restore_command;\nALTER SYSTEM RESET recovery_target;\n\
         ALTER SYSTEM RESET recovery_target_time;\nALTER SYSTEM RESET recovery_target_timeline;\n\
         ALTER SYSTEM RESET recovery_target_action;\nALTER SYSTEM RESET hot_standby;\n\
         SELECT pg_reload_conf();\n",
        "the reset of the recovery settings",
    )
    .map_err(|e| Fail::Step("restore", e.into()))?;
    Ok(())
}

/// The arguments of `fstp-backup restore` for `fresh` and `target`.
#[must_use]
pub fn restore_args(fresh: &Path, target: Option<u64>) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = vec!["restore".into(), fresh.into()];
    if let Some(t) = target {
        a.push("--to".into());
        a.push(t.to_string().into());
    }
    a
}

/// `fstp-admin restore [--to <time>]`: both clusters to the newest point,
/// or to the time `target` (ADR-028 records of lanes L27 and
/// `m10/backup-pitr`). With the services stopped, the witness store is
/// rebuilt from its copies where it is missing or behind (ADR-012 record
/// of lane m10/witness-copy), then both clusters are
/// restored and checked in fresh directories. Only when both succeed are
/// both swapped in, and the old ones stay beside them. Then each restored
/// cluster promotes, each process keeps the newest copy of its keys that
/// opens, both audit chains are declared at the witness (ADR-012
/// record of lane `m10/declared-restore`), the services start, and a fresh base backup of both runs.
///
/// # Errors
///
/// [`Fail::Time`] for a refused target, [`Fail::Step`] when a part fails.
/// When a restore fails, nothing is swapped and the services start again.
/// When the keys of the vault or the cell open from no copy, the services
/// stay stopped.
pub fn restore(layout: &Layout, target: Option<u64>) -> Result<(), Fail> {
    if layout.cfg.backup.is_none() {
        return Err(Fail::Waits(
            "restore needs \"backup\" in the configuration file",
        ));
    }
    if let Some(t) = target {
        let now = u64::try_from(crate::pki::now()).unwrap_or(0);
        check_target(layout, t, now)?;
        confirm_loss(t, now)?;
    }
    let m = Manager::new(layout);
    // ADR-012 record of lane m10/witness-copy: the witness stops too, so
    // its store can be rebuilt before it starts again.
    for s in [
        stack::edge(layout),
        stack::cell(layout),
        stack::vault(layout),
        stack::witness(layout),
    ] {
        m.stop(&s).map_err(|e| Fail::Step("restore", e.into()))?;
    }
    // Decided by Daniel on 2026-11-24: the witness store comes back from
    // its copies before the databases, so a failure changes no database.
    if let Err(e) = crate::witness::rebuild(layout) {
        start(layout)?;
        return Err(e);
    }
    let stamp = crate::pki::now();
    let fresh = |c: Cluster| {
        layout
            .pg_data(c)
            .with_file_name(format!("{}.restored-{stamp}", c.name()))
    };
    // Decided by Daniel on 2026-11-24: both clusters are restored and
    // checked first, and neither is swapped unless both succeed.
    let mut failed = None;
    for c in Cluster::ALL {
        m.stop(&crate::pg::service(layout, c))
            .map_err(|e| Fail::Step("restore", e.into()))?;
        let mut cmd = Command::new(layout.bin("fstp-backup"));
        let (k, v) = backup_env(layout, c);
        cmd.env(k, v).args(restore_args(&fresh(c), target));
        match run_logged(&mut cmd, &m.log()) {
            Ok(Some(0)) => out(&[
                Part::T("  done     restored and checked the "),
                Part::T(c.name()),
                Part::T(" database in "),
                Part::P(&fresh(c)),
            ]),
            Ok(Some(ARCHIVE_ENDS_FIRST)) => {
                failed = Some(Fail::Time(TimeRefusal::ArchiveEndsFirst));
                break;
            }
            Ok(code) => {
                failed = Some(Fail::Step(
                    "restore",
                    Cause::Run(RunFail::Exit(layout.bin("fstp-backup"), code)),
                ));
                break;
            }
            Err(e) => {
                failed = Some(Fail::Step("restore", e.into()));
                break;
            }
        }
    }
    if let Some(f) = failed {
        for c in Cluster::ALL {
            let _ = std::fs::remove_dir_all(fresh(c));
        }
        out(&[Part::T(
            "  skipped  the swap: the current databases are unchanged",
        )]);
        start(layout)?;
        return Err(f);
    }
    // ADR-012 record of lane m10/backup-followups: the current TLS files go
    // into each restored directory before PostgreSQL starts on it.
    let tls = renew_server_tls_if_due(layout).and_then(|()| {
        Cluster::ALL
            .iter()
            .try_for_each(|c| put_current_tls(layout, *c, &fresh(*c)))
    });
    if let Err(e) = tls {
        for c in Cluster::ALL {
            let _ = std::fs::remove_dir_all(fresh(c));
        }
        start(layout)?;
        return Err(e);
    }
    if let Err(e) = swap_both(layout, &m, stamp, &fresh) {
        start(layout)?;
        return Err(e);
    }
    restore_keystores(layout, &m)?;
    // ADR-012 record of lane m10/declared-restore: both chains are
    // declared at the witness before the services start, so the cell and
    // the vault start and report the lost window. A failed declaration is
    // reported after the start, and the services then refuse as before.
    let declared = declare_restore(layout, &m);
    match &declared {
        Ok(()) => out(&[Part::T(
            "  done     declared the restore of both audit logs at the witness",
        )]),
        Err(e) => crate::fail::report(e),
    }
    let started = start(layout);
    // Decided by Daniel on 2026-11-24: a fresh base backup of both
    // clusters right after the restore, so the next restore starts on the
    // new timeline.
    match backup(layout) {
        Ok(()) => {}
        Err(e) => {
            crate::fail::report(&e);
            out(&[Part::T(
                "  The restore stands. Run fstp-admin backup once the cause is fixed.",
            )]);
        }
    }
    started.and(declared)
}

/// Declares the restore of both chains at the stopped witness (ADR-012
/// record of lane m10/declared-restore, [`crate::declare`]).
fn declare_restore(layout: &Layout, m: &Manager) -> Result<(), Fail> {
    let mut state = crate::state::State::load(&layout.admin_dir().join("state"))
        .map_err(|_| Fail::Step("declare restore", Cause::Io))?;
    let cell = crate::setup::cell_id(&mut state)?;
    crate::declare::declare_both(layout, m, &cell)
}

/// The TLS files of a cluster, in `<data>/tls` (ADR-028 "PostgreSQL"):
/// the server certificate, its expiry sidecar, its key and the CA.
pub const TLS_FILES: [&str; 4] = ["server.pem", "server.pem.expires", "server.key", "ca.pem"];

/// Puts the live TLS files of cluster `c` into the restored data
/// directory `restored`, before any PostgreSQL starts on it (ADR-012
/// record of lane m10/backup-followups, rows "TLS files after a restore"
/// and "TLS files in the drill"). A base backup carries the files of its
/// own time, and the cell and the vault pin the live server key (I-83).
///
/// # Errors
///
/// [`Fail::Step`] when a live file is missing or a copy fails.
pub fn put_current_tls(layout: &Layout, c: Cluster, restored: &Path) -> Result<(), Fail> {
    let step = "restore";
    let live = layout.pg_data(c).join("tls");
    let to = restored.join("tls");
    std::fs::create_dir_all(&to).map_err(io(step))?;
    for name in TLS_FILES {
        let bytes = std::fs::read(live.join(name)).map_err(io(step))?;
        write_atomic(&to.join(name), &bytes, 0o600).map_err(io(step))?;
    }
    out(&[
        Part::T("  done     put the current TLS files into the restored "),
        Part::T(c.name()),
        Part::T(" database"),
    ]);
    Ok(())
}

/// Before a restore copies the live TLS files: when a live server
/// certificate needs a new issue (`pki::needs_issue`), issues it from the
/// database CA, records its key and writes the service configurations
/// again, as `renew` does, so the restored directories get current files
/// (ADR-028 record of lane `m10/backup-followups`, row "TLS after a
/// restore"). The services are stopped then, and the restore starts them.
fn renew_server_tls_if_due(layout: &Layout) -> Result<(), Fail> {
    let due = Cluster::ALL
        .iter()
        .any(|c| crate::pki::needs_issue(&layout.pg_data(*c).join("tls").join("server.pem")));
    if !due {
        return Ok(());
    }
    let mut state = State::load(&layout.admin_dir().join("state")).map_err(io("restore"))?;
    let cell = crate::setup::cell_id(&mut state)?;
    let cas = crate::setup::cas(layout)?;
    let facts = crate::setup::credentials(layout, &mut state, &cas, cell)?;
    crate::setup::write_configs(layout, &facts)?;
    out(&[Part::T(
        "  done     renewed the database server certificates before the restore",
    )]);
    Ok(())
}

/// Swaps both fresh directories in, each live one moved to
/// `<cluster>.before-restore-<stamp>`. When a rename fails, every swap
/// done so far is put back.
fn swap_both(
    layout: &Layout,
    m: &Manager,
    stamp: i64,
    fresh: &dyn Fn(Cluster) -> PathBuf,
) -> Result<(), Fail> {
    let old = |c: Cluster| {
        layout
            .pg_data(c)
            .with_file_name(format!("{}.before-restore-{stamp}", c.name()))
    };
    let mut done: Vec<Cluster> = Vec::new();
    for c in Cluster::ALL {
        let data = layout.pg_data(c);
        let swapped = std::fs::rename(&data, old(c)).is_ok()
            && (std::fs::rename(fresh(c), &data).is_ok() || {
                let _ = std::fs::rename(old(c), &data);
                false
            });
        if !swapped {
            for d in done.iter().rev() {
                let _ = std::fs::rename(layout.pg_data(*d), fresh(*d));
                let _ = std::fs::rename(old(*d), layout.pg_data(*d));
            }
            return Err(Fail::Step("restore", Cause::Io));
        }
        done.push(c);
    }
    for c in Cluster::ALL {
        let data = layout.pg_data(c);
        if layout.cfg.services == Services::Systemd {
            let mut g = Command::new("chown");
            g.arg("-R").arg("postgres:postgres").arg(&data);
            run_ok(&mut g, &m.log()).map_err(|e| Fail::Step("restore", e.into()))?;
        }
        out(&[
            Part::T("  done     swapped in the "),
            Part::T(c.name()),
            Part::T(" database; the old one is in "),
            Part::P(&old(c)),
        ]);
    }
    Ok(())
}

/// After the clusters are restored (ADR-028 record of lane L27, row
/// "Restore"): starts the two clusters, then runs `fstp-vault
/// restore-keystore` and `fstp-cell restore-keystore`, in start order,
/// with both services stopped. Each keeps the newest copy of its keys that
/// opens: the restored database or the newest keystore snapshot.
///
/// # Errors
///
/// [`Fail::Refused`] naming the service whose keys open from no copy.
/// The services stay stopped then.
fn restore_keystores(layout: &Layout, m: &Manager) -> Result<(), Fail> {
    for c in Cluster::ALL {
        m.ensure(&crate::pg::service(layout, c))
            .map_err(|e| Fail::Step("restore", e.into()))?;
        // ADR-028 record of lane `m10/backup-pitr`: the restored cluster
        // replays and promotes before any key step reads it.
        await_promotion(layout, c)?;
    }
    // After `restore-keys` (ADR-028 record of lane `m10/guard-key`, part
    // 2): each held entry is released with the epochs of the restored
    // databases, before any keystore opens.
    crate::custodian::release_held(layout, m)?;
    for (step, user, bin, env, service) in [
        (
            "fstp-vault restore-keystore",
            stack::VAULT_USER,
            "fstp-vault",
            "FSTP_VAULT_CONFIG",
            "vault",
        ),
        (
            "fstp-cell restore-keystore",
            stack::CELL_USER,
            "fstp-cell",
            "FSTP_CELL_CONFIG",
            "cell",
        ),
    ] {
        let mut cmd = stack::as_user(layout, user, &layout.bin(bin));
        cmd.env(env, layout.config_file(service))
            .arg("restore-keystore");
        match crate::svc::run_logged(&mut cmd, &m.log())
            .map_err(|e| Fail::Step("restore", e.into()))?
        {
            Some(0) => out(&[
                Part::T("  done     checked the keys of the "),
                Part::T(service),
            ]),
            code => return Err(Fail::Refused(step, code)),
        }
    }
    Ok(())
}

/// The copy id in a key copy's clear header: bytes 26 to 41 (ADR-004
/// record of lane L16).
#[must_use]
pub fn copy_id(bytes: &[u8]) -> Option<String> {
    match bytes.get(0..4) {
        Some(b"FKX1") => bytes.get(26..42).map(crate::pki::hex),
        // A guarded copy (ADR-028 record of lane `m10/guard-key`).
        Some(b"FGC1") => bytes.get(12..28).map(crate::pki::hex),
        _ => None,
    }
}

/// Whether a copy is sealed to the custodian's guard (`"FGC1"`), so its
/// passphrase alone does not open it (ADR-028 record of lane
/// `m10/guard-key`, part 3).
#[must_use]
pub fn is_guarded(bytes: &[u8]) -> bool {
    bytes.get(0..4) == Some(b"FGC1".as_slice())
}

/// The entries `backup-keys` copies: the list `restore-keys` requires
/// (ADR-028 record of lane `m10/guard-key`, part 3).
#[must_use]
pub fn backup_entries(route_feed: bool) -> Vec<Entry> {
    crate::custodian::copy_entries(route_feed)
}

/// Copies each custody entry to `dest`, stopping its key service for the
/// copy. Returns whether every copy is guarded.
fn copy_each_entry(
    layout: &Layout,
    m: &Manager,
    dest: &Path,
    step: &'static str,
) -> Result<bool, Fail> {
    let mut guarded = true;
    for e in backup_entries(crate::route::ROUTE_FEED) {
        let file = dest.join(format!("{}.fkx", e.name()));
        let services = stack::keyd(layout, e);
        for s in &services {
            m.stop(s).map_err(|c| Fail::Step(step, c.into()))?;
        }
        let creds = layout.admin_dir().join("keyd-credential");
        let _ = std::fs::remove_dir_all(&creds);
        let pass = std::fs::read(layout.keyd_passphrase(e)).map_err(io(step));
        let r = pass.and_then(|p| {
            write_atomic(&creds.join(fstp_keyd_credential()), &p, 0o600).map_err(io(step))?;
            let mut c = Command::new(layout.bin("fstp-keyd"));
            if let Some((host, port)) = &layout.cfg.custodian {
                crate::custodian::stage_credentials(layout, e, &creds).map_err(io(step))?;
                c.env(
                    "FSTP_KEYD_GUARD",
                    crate::custodian::target_text(host, *port),
                )
                .env("FSTP_KEYD_GUARD_ENTRY", e.name());
            }
            c.env("CREDENTIALS_DIRECTORY", &creds)
                .arg("export")
                .arg(layout.keyd_volume(e))
                .arg(&file);
            run_logged(&mut c, &m.log()).map_err(|e| Fail::Step(step, e.into()))
        });
        let _ = std::fs::remove_dir_all(&creds);
        for s in &services {
            m.ensure(s).map_err(|c| Fail::Step(step, c.into()))?;
        }
        match r? {
            Some(0) => {}
            Some(2) => {
                return Err(Fail::Waits(
                    "the installed fstp-keyd has no export command yet (lane L16)",
                ));
            }
            code => {
                return Err(Fail::Step(
                    step,
                    Cause::Run(RunFail::Exit(layout.bin("fstp-keyd"), code)),
                ));
            }
        }
        let bytes = std::fs::read(&file).map_err(io(step))?;
        guarded &= is_guarded(&bytes);
        let id = copy_id(&bytes).ok_or(Fail::Step(step, Cause::Io))?;
        write_atomic(
            &dest.join(format!("{}.fkx.id", e.name())),
            format!("{id}\n").as_bytes(),
            0o600,
        )
        .map_err(io(step))?;
        out(&[
            Part::T("  done     copy of the "),
            Part::T(e.name()),
            Part::T(" entry, id "),
            Part::Name(&id),
        ]);
    }
    Ok(guarded)
}

/// `fstp-admin backup-keys <dest>`: one passphrase-sealed copy per custody
/// entry, each with its copy id in `<entry>.fkx.id`, and the sealed key
/// files beside them (ADR-028 "Simple key backup"). Each entry
/// stops for its copy and starts again. When every copy is guarded, each
/// entry's passphrase follows as `<entry>.passphrase`, which
/// `restore-keys` reads (ADR-028).
///
/// # Errors
///
/// [`Fail::Waits`] in direct mode or when `fstp-keyd` has no `export` yet,
/// [`Fail::Missing`] for a directory that holds a copy or a passphrase.
pub fn backup_keys(layout: &Layout, state: &mut State, dest: &Path) -> Result<(), Fail> {
    if layout.cfg.custody_simulator.is_some() {
        return Err(Fail::Waits(
            "the custody simulator keeps its keys in memory, so there is nothing to copy",
        ));
    }
    // Every copy is guarded by the second custodian (ADR-028).
    if layout.cfg.custodian.is_none() && layout.cfg.services == crate::config::Services::Systemd {
        return Err(Fail::Waits(
            "the second custodian: run fstp-admin pair-custodian <host> first",
        ));
    }
    let step = "key copy";
    if let Some(file) = crate::custodian::occupied(dest) {
        return Err(Fail::Missing(
            file,
            "nothing: pick an empty directory for the copy",
        ));
    }
    crate::custodian::private_dir(dest).map_err(io(step))?;
    let m = Manager::new(layout);
    // Stopping a key service also stops every unit that needs it.
    let before = m.running_of(stack::all(layout));
    let copied = copy_each_entry(layout, &m, dest, step);
    let again = m.start_all(&before);
    let guarded = match copied {
        Ok(g) => g,
        Err(e) => return Err(copy_failed(e, again)),
    };
    finish_key_copy(layout, state, dest, guarded, again)
}

/// The failure of `backup-keys` when the export of an entry failed with
/// `e`, and `again` is the result of starting the services that ran
/// before. A failed step of the copy reports the copy and the start
/// apart, so neither points to setup.
fn copy_failed(e: Fail, again: Result<(), RunFail>) -> Fail {
    match (e, again) {
        (Fail::Step(_, cause), Ok(())) => Fail::KeyCopy(KeyCopyEnd::NotCopied(cause)),
        (Fail::Step(_, cause), Err(c)) => Fail::KeyCopy(KeyCopyEnd::Neither(cause, Cause::Run(c))),
        (e, again) => {
            if again.is_err() {
                out(&[Part::T(
                    "  failed   some services did not start again: run fstp-admin start",
                )]);
            }
            e
        }
    }
}

/// Ends `backup-keys` once every entry is copied: copies the sealed key
/// files and the passphrases of guarded copies, records the copy, and
/// says where it is and how to keep it. `again` is the result of
/// starting the services that ran before, reported apart from the copy.
///
/// # Errors
///
/// [`KeyCopyEnd::NotCopied`] for a key file that was not read or written
/// while every service started, [`KeyCopyEnd::NotStarted`] for
/// a complete copy and a service that did not start, and
/// [`KeyCopyEnd::Neither`] when both failed.
fn finish_key_copy(
    layout: &Layout,
    state: &mut State,
    dest: &Path,
    guarded: bool,
    again: Result<(), RunFail>,
) -> Result<(), Fail> {
    let copied = record_key_copy(layout, state, dest, guarded);
    match (copied, again) {
        (Ok(with_passphrases), again) => {
            say_where_the_copy_is(layout, dest, with_passphrases);
            again.map_err(|c| Fail::KeyCopy(KeyCopyEnd::NotStarted(Cause::Run(c))))
        }
        (Err(e), Ok(())) => Err(Fail::KeyCopy(KeyCopyEnd::NotCopied(e))),
        (Err(e), Err(c)) => Err(Fail::KeyCopy(KeyCopyEnd::Neither(e, Cause::Run(c)))),
    }
}

/// The longest sealed key file `backup-keys` copies. The services own
/// these files, so root reads them without following a link or waiting
/// on a FIFO, and only up to this size.
const SEALED_FILE_MAX: u64 = 1 << 20;

/// Records the copy after all required key files and applicable passphrases have been written.
/// Returns whether the passphrases are beside the copy.
///
/// # Errors
///
/// [`Cause::Io`] for a required key file that does not read, an optional
/// one that exists and does not read, or a file or the state that is not
/// written. Nothing is recorded then.
fn record_key_copy(
    layout: &Layout,
    state: &mut State,
    dest: &Path,
    guarded: bool,
) -> Result<bool, Cause> {
    let io = |_: std::io::Error| Cause::Io;
    // A backup key is optional only on a host without database backups:
    // with backups configured, or once a pin shows a key was made,
    // setup made one for each cluster.
    let backup_optional = |c: Cluster| {
        layout.cfg.backup.is_none()
            && std::fs::symlink_metadata(layout.backup_state(c).join(KEY_PIN)).is_err()
    };
    for (from, to, optional) in [
        (
            layout.creds("cell").join("cell-keys.sealed"),
            "cell-keys.sealed",
            false,
        ),
        (
            layout.creds("witness").join("receipt.key"),
            "witness-receipt.key",
            false,
        ),
        (
            layout.creds("backup-app").join("cluster-backup.key"),
            "backup-app.key",
            backup_optional(Cluster::App),
        ),
        (
            layout.creds("backup-vault").join("cluster-backup.key"),
            "backup-vault.key",
            backup_optional(Cluster::Vault),
        ),
    ] {
        match crate::setup::read_regular(&from, SEALED_FILE_MAX) {
            Ok(b) => write_atomic(&dest.join(to), &b, 0o600).map_err(io)?,
            Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
    }
    // Decided by Daniel on 2026-11-24: the passphrases go beside guarded
    // copies, so restore-keys asks for nothing (ADR-028 record of lane
    // `m10/guard-key`, part 3).
    let with_passphrases = crate::custodian::write_passphrases(
        layout,
        dest,
        guarded && layout.cfg.custodian.is_some(),
    )
    .map_err(io)?;
    state
        .mark_and_set(
            "keys-copied",
            crate::status::KEYS_COPIED_AT,
            &crate::pki::now().to_string(),
        )
        .map_err(io)?;
    Ok(with_passphrases)
}

/// Says where the copy in `dest` is and how to keep it.
fn say_where_the_copy_is(layout: &Layout, dest: &Path, with_passphrases: bool) {
    if with_passphrases {
        out(&[
            Part::T("The copy and the passphrases that open it are in "),
            Part::P(dest),
            Part::T("."),
        ]);
        out(&[Part::T(
            "Keep this directory somewhere safe off this host, and not with the second custodian machine.",
        )]);
    } else {
        out(&[
            Part::T("The copy is in "),
            Part::P(dest),
            Part::T(". It opens only with the passphrases in "),
            Part::P(&layout.etc("keyd")),
            Part::T(": keep those apart from the copy."),
        ]);
    }
}

fn fstp_keyd_credential() -> &'static str {
    "fstp-keyd-passphrase"
}

/// The origin certificate file a service serves, public and in PEM.
const ORIGIN_CERT: &str = "origin.pem";

fn sidecars(layout: &Layout) -> String {
    let mut out = String::new();
    for dir in ["cell", "vault", "witness", "edge"] {
        if let Ok(rd) = std::fs::read_dir(layout.creds(dir)) {
            let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            for p in names {
                // Compare origin.pem itself because copying an
                // admin-supplied certificate does not update its expiry
                // sidecar.
                if p.extension().is_some_and(|x| x == "expires")
                    || p.file_name().is_some_and(|n| n == ORIGIN_CERT)
                {
                    out.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
                }
            }
        }
    }
    out
}

/// `fstp-admin renew`: issues again every certificate near its end,
/// restarts the services that read them, and updates the host's route
/// with the new pins (ADR-028 "Certificates").
///
/// # Errors
///
/// [`Fail::Step`] naming the part that failed.
pub fn renew(layout: &Layout) -> Result<(), Fail> {
    let mut state = State::load(&layout.admin_dir().join("state")).map_err(io("renew"))?;
    let cell = crate::setup::cell_id(&mut state)?;
    let cas = crate::setup::cas(layout)?;
    let before = sidecars(layout);
    let spki_before = (
        state.get("server-spki.app").map(str::to_owned),
        state.get("server-spki.vault").map(str::to_owned),
    );
    let facts = crate::setup::credentials(layout, &mut state, &cas, cell)?;
    crate::setup::write_configs(layout, &facts)?;
    let spki_after = (
        state.get("server-spki.app").map(str::to_owned),
        state.get("server-spki.vault").map(str::to_owned),
    );
    let m = Manager::new(layout);
    // ADR-028 record of lane `m10/guard-key`: the guard client
    // certificates renew with the others, and each fstp-keyd entry reads
    // its new one at a restart.
    if layout.cfg.services == crate::config::Services::Systemd
        && crate::custodian::ensure_clients(layout)?
    {
        let before = m.running_of(stack::all(layout));
        let keyd: Vec<crate::svc::Service> = crate::custodian::guarded_entries()
            .into_iter()
            .flat_map(|e| stack::keyd(layout, e))
            .collect();
        m.restart_keeping(&keyd, &before)
            .map_err(|e| Fail::Step("renew", e.into()))?;
        out(&[Part::T(
            "  done     custodian certificates renewed and key custody restarted",
        )]);
    }
    let services = renew_restarts(
        layout,
        before != sidecars(layout),
        spki_before != spki_after,
    );
    if services.is_empty() {
        out(&[Part::T("  skipped  certificates (none near its end)")]);
    } else {
        for s in services.iter().rev() {
            m.stop(s).map_err(|e| Fail::Step("renew", e.into()))?;
        }
        for s in &services {
            m.ensure(s).map_err(|e| Fail::Step("renew", e.into()))?;
        }
        out(&[Part::T(
            "  done     certificates renewed and services restarted",
        )]);
    }
    crate::route::ensure_own(layout, &m, cell)?;
    if renew_job_logins(
        layout,
        &m,
        &[(Cluster::App, &cas.app_db), (Cluster::Vault, &cas.vault_db)],
    )? {
        out(&[Part::T(
            "  done     database agent and backup logins renewed",
        )]);
    }
    Ok(())
}

/// The services `renew` restarts, in start order: none when neither the
/// service certificates nor a database server digest changed. A changed
/// digest adds both database clusters.
pub(crate) fn renew_restarts(
    layout: &Layout,
    certs_changed: bool,
    spki_changed: bool,
) -> Vec<crate::svc::Service> {
    if !certs_changed && !spki_changed {
        return Vec::new();
    }
    let mut services = Vec::new();
    if spki_changed {
        services.extend(Cluster::ALL.iter().map(|c| crate::pg::service(layout, *c)));
    }
    services.extend([
        stack::witness(layout),
        stack::vault(layout),
        stack::cell(layout),
    ]);
    if crate::route::ROUTE_FEED {
        services.push(stack::control(layout));
    }
    services.push(stack::edge(layout));
    services
}

/// `fstp-admin start`: every service in order.
///
/// # Errors
///
/// [`Fail::Step`] naming the service that did not start.
pub fn start(layout: &Layout) -> Result<(), Fail> {
    let m = Manager::new(layout);
    for s in stack::all(layout) {
        m.ensure(&s).map_err(|e| Fail::Step("start", e.into()))?;
    }
    Ok(())
}

/// `fstp-admin stop`: every service in reverse order.
///
/// # Errors
///
/// [`Fail::Step`] naming the service that did not stop.
pub fn stop(layout: &Layout) -> Result<(), Fail> {
    let m = Manager::new(layout);
    for s in stack::all(layout).iter().rev() {
        m.stop(s).map_err(|e| Fail::Step("stop", e.into()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_layout(tag: &str, backup: bool) -> (PathBuf, Layout) {
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-{tag}-{}-{}",
            std::process::id(),
            crate::pki::now()
        ));
        let store = if backup {
            r#""backup":{"endpoint":"s3.example.eu","region":"gra","bucket":"fstp-backups","port":443},"#
        } else {
            ""
        };
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},"services":"direct",{store}
            "paths":{{"etc":"{0}/etc","state":"{0}/state","bin":"{0}/bin","pg_bin":"/usr/lib/postgresql/16/bin"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        (root, layout)
    }

    fn put(dir: &Path, name: &str, text: &str) {
        std::fs::create_dir_all(dir).unwrap_or_else(|_| panic!("dir"));
        std::fs::write(dir.join(name), text).unwrap_or_else(|_| panic!("{name}"));
    }

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap_or_else(|_| panic!("{}", p.display()))
    }

    /// A key copy ending with the sources of `setup`, its result, the
    /// state and the lines `backup-keys` says, its report included.
    struct Ended {
        root: PathBuf,
        dest: PathBuf,
        state: State,
        result: Result<(), Fail>,
        said: Vec<String>,
    }

    /// Ends a key copy in `dest` (a directory unless `dest_is_file`) with
    /// `restart`, after `prepare` changed the sources.
    fn end_copy(
        tag: &str,
        dest_is_file: bool,
        restart: Result<(), RunFail>,
        prepare: impl FnOnce(&Layout),
    ) -> Ended {
        end_copy_on(tag, false, None, dest_is_file, restart, prepare)
    }

    /// As [`end_copy`], on a host with database backups when `backup`,
    /// and with an earlier copy recorded at `earlier`.
    fn end_copy_on(
        tag: &str,
        backup: bool,
        earlier: Option<&str>,
        dest_is_file: bool,
        restart: Result<(), RunFail>,
        prepare: impl FnOnce(&Layout),
    ) -> Ended {
        let (root, layout) = temp_layout(tag, backup);
        put(&layout.creds("cell"), "cell-keys.sealed", "sealed");
        put(&layout.creds("witness"), "receipt.key", "receipt");
        prepare(&layout);
        let dest = root.join("copy");
        if dest_is_file {
            std::fs::write(&dest, b"x").unwrap_or_else(|_| panic!("file"));
        } else {
            std::fs::create_dir_all(&dest).unwrap_or_else(|_| panic!("dest"));
        }
        let mut state = State::load(&root.join("state.txt")).unwrap_or_else(|_| panic!("state"));
        if let Some(at) = earlier {
            state
                .mark_and_set("keys-copied", crate::status::KEYS_COPIED_AT, at)
                .unwrap_or_else(|_| panic!("earlier"));
        }
        let (result, mut said) = crate::say::captured(|| {
            let r = finish_key_copy(&layout, &mut state, &dest, false, restart);
            if let Err(f) = &r {
                crate::fail::report(f);
            }
            r
        });
        said.retain(|l| !l.is_empty());
        Ended {
            root,
            dest,
            state,
            result,
            said,
        }
    }

    fn failed_start() -> Result<(), RunFail> {
        Err(RunFail::Exit(PathBuf::from("/bin/false"), Some(1)))
    }

    /// ADR-028 "Simple key backup": a complete copy is recorded and says
    /// where it is. An absent optional backup key is not copied.
    #[test]
    fn adr028_key_copy_is_recorded_and_located() {
        let e = end_copy("key-copy-ok", false, Ok(()), |_| {});
        assert_eq!(e.result, Ok(()));
        assert!(e.state.done("keys-copied"));
        assert!(e.state.get(crate::status::KEYS_COPIED_AT).is_some());
        assert_eq!(read(&e.dest.join("cell-keys.sealed")), "sealed");
        assert_eq!(read(&e.dest.join("witness-receipt.key")), "receipt");
        assert!(
            !e.dest.join("backup-app.key").exists(),
            "no source, no copy"
        );
        assert!(
            e.said.iter().any(|l| l.starts_with("out: The copy is in ")),
            "{:?}",
            e.said
        );
        assert!(
            e.said.iter().all(|l| !l.starts_with("err: ")),
            "{:?}",
            e.said
        );
        let _ = std::fs::remove_dir_all(&e.root);
    }

    /// ADR-028 "Simple key backup": when a service does not start again
    /// after a complete copy, the copy is still recorded and located, and
    /// the report says the copy is complete and names `fstp-admin start`,
    /// never setup.
    #[test]
    fn adr028_key_copy_complete_reports_the_failed_start_alone() {
        let e = end_copy("key-copy-start", false, failed_start(), |_| {});
        assert!(
            matches!(
                e.result,
                Err(Fail::KeyCopy(KeyCopyEnd::NotStarted(Cause::Run(_))))
            ),
            "{:?}",
            e.result
        );
        assert_ne!(e.result.as_ref().map_err(Fail::code), Err(0));
        assert!(e.state.done("keys-copied"));
        assert!(e.state.get(crate::status::KEYS_COPIED_AT).is_some());
        assert!(
            e.said.iter().any(|l| l.starts_with("out: The copy is in ")),
            "{:?}",
            e.said
        );
        assert!(
            e.said.contains(&"err: The key copy is complete. Some services failed to start. Fix the service error below, then run fstp-admin start.".to_owned()),
            "{:?}",
            e.said
        );
        assert!(e.said.iter().all(|l| !l.contains("setup")), "{:?}", e.said);
        let _ = std::fs::remove_dir_all(&e.root);
    }

    /// ADR-028 "Simple key backup": when a file cannot be written, the
    /// copy is not recorded. With every service started, that is the only
    /// failure reported.
    #[test]
    fn adr028_key_copy_unwritten_is_not_recorded() {
        let e = end_copy("key-copy-unwritten", true, Ok(()), |_| {});
        assert!(
            matches!(
                e.result,
                Err(Fail::KeyCopy(KeyCopyEnd::NotCopied(Cause::Io)))
            ),
            "{:?}",
            e.result
        );
        assert!(!e.state.done("keys-copied"));
        assert!(e.state.get(crate::status::KEYS_COPIED_AT).is_none());
        assert!(
            e.said.iter().all(|l| !l.starts_with("out: The copy is")),
            "{:?}",
            e.said
        );
        assert!(
            e.said.contains(&"err: The key copy did not finish. Fix the file or export error below, then run fstp-admin backup-keys again with an empty destination.".to_owned()),
            "{:?}",
            e.said
        );
        assert!(e.said.iter().all(|l| !l.contains("setup")), "{:?}", e.said);
        let _ = std::fs::remove_dir_all(&e.root);
    }

    /// ADR-028 "Simple key backup": a failed copy and a failed start are
    /// both reported, each with its own next step, and nothing is
    /// recorded.
    #[test]
    fn adr028_key_copy_and_start_failures_are_both_reported() {
        let e = end_copy("key-copy-both", true, failed_start(), |_| {});
        assert!(
            matches!(
                e.result,
                Err(Fail::KeyCopy(KeyCopyEnd::Neither(Cause::Io, Cause::Run(_))))
            ),
            "{:?}",
            e.result
        );
        assert!(!e.state.done("keys-copied"));
        let said = e.said.join("\n");
        assert!(
            said.contains("did not finish and was not recorded"),
            "{said}"
        );
        assert!(
            said.contains("then run fstp-admin backup-keys again"),
            "{said}"
        );
        assert!(
            said.contains("Some services also failed to start"),
            "{said}"
        );
        assert!(said.contains("then run fstp-admin start"), "{said}");
        assert!(!said.contains("setup"), "{said}");
        let _ = std::fs::remove_dir_all(&e.root);
    }

    /// ADR-028 "Simple key backup": a required key file that is missing,
    /// or present and not readable as a file, fails the copy, which is
    /// not recorded. So does an optional key file that exists and does
    /// not read.
    #[test]
    fn adr028_key_copy_refuses_an_unreadable_source() {
        type Prepare = fn(&Layout);
        let cases: [(&str, Prepare); 3] = [
            ("key-copy-no-witness", |l| {
                std::fs::remove_file(l.creds("witness").join("receipt.key"))
                    .unwrap_or_else(|_| panic!("remove"));
            }),
            ("key-copy-cell-dir", |l| {
                let p = l.creds("cell").join("cell-keys.sealed");
                std::fs::remove_file(&p).unwrap_or_else(|_| panic!("remove"));
                std::fs::create_dir(&p).unwrap_or_else(|_| panic!("dir"));
            }),
            ("key-copy-backup-dir", |l| {
                let p = l.creds("backup-app").join("cluster-backup.key");
                std::fs::create_dir_all(&p).unwrap_or_else(|_| panic!("dir"));
            }),
        ];
        for (tag, prepare) in cases {
            let e = end_copy(tag, false, Ok(()), prepare);
            assert!(
                matches!(
                    e.result,
                    Err(Fail::KeyCopy(KeyCopyEnd::NotCopied(Cause::Io)))
                ),
                "{tag}: {:?}",
                e.result
            );
            assert!(!e.state.done("keys-copied"), "{tag}");
            assert!(
                e.state.get(crate::status::KEYS_COPIED_AT).is_none(),
                "{tag}"
            );
            let _ = std::fs::remove_dir_all(&e.root);
        }
    }

    /// ADR-028 "Simple key backup": on a host with database backups, or
    /// once a pin shows a backup key was made, a missing backup key of
    /// either cluster fails the copy. The earlier copy's time stays.
    #[test]
    fn adr028_key_copy_requires_the_backup_keys_of_a_backup_host() {
        for (tag, backup, missing) in [
            ("key-copy-cfg-app", true, Cluster::App),
            ("key-copy-cfg-vault", true, Cluster::Vault),
            ("key-copy-pin-app", false, Cluster::App),
            ("key-copy-pin-vault", false, Cluster::Vault),
        ] {
            let e = end_copy_on(tag, backup, Some("100"), false, Ok(()), |l| {
                for c in Cluster::ALL {
                    if !backup {
                        put(&l.backup_state(c), KEY_PIN, "pin\n");
                    }
                    if c != missing {
                        put(&l.creds(&format!("backup-{}", c.name())), KEY_FILE, "k");
                    }
                }
            });
            assert!(
                matches!(
                    e.result,
                    Err(Fail::KeyCopy(KeyCopyEnd::NotCopied(Cause::Io)))
                ),
                "{tag}: {:?}",
                e.result
            );
            assert_eq!(
                e.state.get(crate::status::KEYS_COPIED_AT),
                Some("100"),
                "{tag}"
            );
            let reloaded =
                State::load(&e.root.join("state.txt")).unwrap_or_else(|_| panic!("state"));
            assert_eq!(
                reloaded.get(crate::status::KEYS_COPIED_AT),
                Some("100"),
                "{tag}"
            );
            let _ = std::fs::remove_dir_all(&e.root);
        }
        let e = end_copy_on("key-copy-cfg-both", true, None, false, Ok(()), |l| {
            for c in Cluster::ALL {
                put(&l.creds(&format!("backup-{}", c.name())), KEY_FILE, "k");
            }
        });
        assert_eq!(e.result, Ok(()));
        assert_eq!(read(&e.dest.join("backup-app.key")), "k");
        assert_eq!(read(&e.dest.join("backup-vault.key")), "k");
        let _ = std::fs::remove_dir_all(&e.root);
    }

    /// ADR-028 "Simple key backup": a link or a FIFO at a required key
    /// file fails the copy without waiting. Neither source is copied and
    /// nothing is recorded.
    #[test]
    fn adr028_key_copy_refuses_a_link_or_fifo_source() {
        type Prepare = fn(&Layout);
        let cases: [(&str, &str, Prepare); 2] = [
            ("key-copy-link", "cell-keys.sealed", |l| {
                let p = l.creds("cell").join("cell-keys.sealed");
                let target = l.creds("cell").join("elsewhere");
                std::fs::rename(&p, &target).unwrap_or_else(|_| panic!("rename"));
                std::os::unix::fs::symlink(&target, &p).unwrap_or_else(|_| panic!("link"));
            }),
            ("key-copy-fifo", "witness-receipt.key", |l| {
                let p = l.creds("witness").join("receipt.key");
                std::fs::remove_file(&p).unwrap_or_else(|_| panic!("remove"));
                let made = std::process::Command::new("mkfifo")
                    .arg(&p)
                    .status()
                    .unwrap_or_else(|_| panic!("mkfifo"));
                assert!(made.success());
            }),
        ];
        for (tag, copied_as, prepare) in cases {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(end_copy(tag, false, Ok(()), prepare));
            });
            let e = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("{tag}: waited"));
            assert!(
                matches!(
                    e.result,
                    Err(Fail::KeyCopy(KeyCopyEnd::NotCopied(Cause::Io)))
                ),
                "{tag}: {:?}",
                e.result
            );
            assert!(!e.dest.join(copied_as).exists(), "{tag}");
            assert!(!e.state.done("keys-copied"), "{tag}");
            let _ = std::fs::remove_dir_all(&e.root);
        }
    }

    /// ADR-028 "Simple key backup": a failed export with every service
    /// started points to backup-keys, and with a failed start also to
    /// `fstp-admin start`. Neither points to setup.
    #[test]
    fn adr028_key_copy_export_failure_never_points_to_setup() {
        let export = || Fail::Step("key copy", Cause::Io);
        assert_eq!(
            copy_failed(export(), Ok(())),
            Fail::KeyCopy(KeyCopyEnd::NotCopied(Cause::Io))
        );
        assert!(matches!(
            copy_failed(export(), failed_start()),
            Fail::KeyCopy(KeyCopyEnd::Neither(Cause::Io, Cause::Run(_)))
        ));
        let waits = Fail::Waits("x");
        assert_eq!(copy_failed(waits.clone(), Ok(())), waits);
        let (_, said) = crate::say::captured(|| {
            crate::fail::report(&copy_failed(export(), Ok(())));
        });
        assert!(
            said.iter()
                .any(|l| l.contains("run fstp-admin backup-keys again")),
            "{said:?}"
        );
        assert!(said.iter().all(|l| !l.contains("setup")), "{said:?}");
    }

    #[test]
    fn adr028_renew_reissues_the_logins_only_setup_wrote() {
        let (root, layout) = temp_layout("job-logins", true);
        let app_ca = crate::pki::Ca::open_or_create(&root.join("ca"), "app-db")
            .unwrap_or_else(|e| panic!("{e:?}"));
        let vault_ca = crate::pki::Ca::open_or_create(&root.join("ca"), "vault-db")
            .unwrap_or_else(|e| panic!("{e:?}"));
        let su = layout.pg_dir(Cluster::App);
        let agent = layout.creds("pgagent-app");
        for (from, to) in [
            ("super.pem", "fstp_super.pem"),
            ("super.key", "fstp_super-key.pem"),
            ("super.password", "fstp_super.password"),
        ] {
            put(&su, from, &format!("renewed {from}"));
            put(&agent, to, "old");
        }
        let soon = crate::pki::now().saturating_add(3_600);
        let later = crate::pki::now().saturating_add(30 * 86_400);
        let app_backup = layout.creds("backup-app");
        put(&app_backup, "repl.pem", "old cert");
        put(&app_backup, "repl.pem.expires", &soon.to_string());
        let vault_backup = layout.creds("backup-vault");
        put(&vault_backup, "repl.pem", "current cert");
        put(&vault_backup, "repl.pem.expires", &later.to_string());

        let m = Manager::new(&layout);
        let cas = [(Cluster::App, &app_ca), (Cluster::Vault, &vault_ca)];
        assert!(renew_job_logins(&layout, &m, &cas).unwrap_or_else(|e| panic!("{e:?}")));

        assert_eq!(read(&agent.join("fstp_super.pem")), "renewed super.pem");
        assert_eq!(read(&agent.join("fstp_super-key.pem")), "renewed super.key");
        assert_eq!(
            read(&agent.join("fstp_super.password")),
            "renewed super.password"
        );
        assert!(!crate::pki::needs_issue(&app_backup.join("repl.pem")));
        assert!(read(&app_backup.join("repl.pem")).starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(app_backup.join("repl.key").is_file());
        assert_eq!(read(&vault_backup.join("repl.pem")), "current cert");
        assert_eq!(
            crate::pki::expires(&vault_backup.join("repl.pem")),
            Some(later)
        );

        assert!(!renew_job_logins(&layout, &m, &cas).unwrap_or_else(|e| panic!("{e:?}")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adr028_renew_leaves_logins_a_host_does_not_use() {
        let (root, layout) = temp_layout("job-logins-none", false);
        let ca = crate::pki::Ca::open_or_create(&root.join("ca"), "app-db")
            .unwrap_or_else(|e| panic!("{e:?}"));
        put(&layout.pg_dir(Cluster::App), "super.pem", "renewed");
        let backup = layout.creds("backup-app");
        let soon = crate::pki::now().saturating_add(3_600);
        put(&backup, "repl.pem", "old cert");
        put(&backup, "repl.pem.expires", &soon.to_string());

        let m = Manager::new(&layout);
        assert!(
            !renew_job_logins(&layout, &m, &[(Cluster::App, &ca)])
                .unwrap_or_else(|e| panic!("{e:?}"))
        );
        assert_eq!(read(&backup.join("repl.pem")), "old cert");
        assert!(!layout.creds("pgagent-app").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adr028_renew_refuses_an_agent_without_its_source_login() {
        let (root, layout) = temp_layout("job-logins-missing", false);
        let ca = crate::pki::Ca::open_or_create(&root.join("ca"), "app-db")
            .unwrap_or_else(|e| panic!("{e:?}"));
        put(&layout.pg_dir(Cluster::App), "super.pem", "renewed");
        put(&layout.creds("pgagent-app"), "fstp_super.pem", "old");

        let m = Manager::new(&layout);
        assert!(matches!(
            renew_job_logins(&layout, &m, &[(Cluster::App, &ca)]),
            Err(Fail::Step("renew", _))
        ));
        assert_eq!(
            read(&layout.creds("pgagent-app").join("fstp_super.pem")),
            "old"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adr028_renew_sees_a_new_origin_certificate() {
        let (root, layout) = temp_layout("sidecars", false);
        assert_eq!(sidecars(&layout), "", "no credentials yet");
        let cell = layout.creds("cell");
        std::fs::create_dir_all(&cell).unwrap_or_else(|_| panic!("dir"));
        let write = |name: &str, text: &str| {
            std::fs::write(cell.join(name), text).unwrap_or_else(|_| panic!("{name}"));
        };
        write(ORIGIN_CERT, "cert one");
        write("origin.key", "key one");
        write("client.expires", "100");
        let first = sidecars(&layout);
        write("origin.key", "key two");
        write("notes.txt", "other");
        assert_eq!(sidecars(&layout), first, "a file that is neither counted");
        write(ORIGIN_CERT, "cert two");
        let second = sidecars(&layout);
        assert_ne!(second, first, "a renewed origin certificate");
        write("client.expires", "200");
        assert_ne!(sidecars(&layout), second, "a renewed expiry");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// I-81, ADR-012 record of lane m10/backup-followups, row "Database
    /// restart": the services restarted after a database cluster restart
    /// are the vault, the cell and the edge, in start order, each after the
    /// units it needs.
    #[test]
    fn adr012_bf_database_clients_restart_in_start_order() {
        let cfg = r#"{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{"relay":"smtp.example.eu","username":"cell"},"services":"direct"}"#;
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        let names: Vec<String> = database_clients(&layout)
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["fstp-vault", "fstp-cell", "fstp-edge"]);
        let clients = database_clients(&layout);
        assert!(
            clients[0]
                .after
                .contains(&crate::pg::service(&layout, Cluster::Vault).name)
        );
        assert!(
            clients[1]
                .after
                .contains(&crate::pg::service(&layout, Cluster::App).name)
        );
        assert!(clients[1].after.iter().any(|a| a == "fstp-vault"));
        assert!(clients[2].after.iter().any(|a| a == "fstp-cell"));
    }

    /// I-83, ADR-012 record of lane m10/backup-followups, row "TLS files
    /// after a restore": the live server certificate, its expiry, its key
    /// and the CA replace the ones a restored directory carries from backup
    /// time, with mode 0600. A missing live file stops the step, so no
    /// restored directory starts with old files.
    #[test]
    fn adr012_bf_restore_puts_the_live_tls_files_in_place() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-bf-tls-{}",
            crate::pki::random_hex(8).unwrap_or_default()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{0}/state","etc":"{0}/etc","bin":"{0}/bin"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        for c in Cluster::ALL {
            let live = layout.pg_data(c).join("tls");
            let restored = root.join(format!("{}.restored", c.name()));
            std::fs::create_dir_all(&live).unwrap();
            std::fs::create_dir_all(restored.join("tls")).unwrap();
            for name in TLS_FILES {
                std::fs::write(live.join(name), format!("current {name}")).unwrap();
                std::fs::write(restored.join("tls").join(name), format!("old {name}")).unwrap();
            }
            put_current_tls(&layout, c, &restored).unwrap();
            for name in TLS_FILES {
                let p = restored.join("tls").join(name);
                assert_eq!(
                    std::fs::read_to_string(&p).unwrap(),
                    format!("current {name}")
                );
                assert_eq!(
                    std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            std::fs::remove_file(live.join("server.key")).unwrap();
            assert!(put_current_tls(&layout, c, &restored).is_err());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// F-044, TH-51, ADR-012 record of lane m10/key-pin-reason, rows
    /// "Refusals" and "Operator side": the pin of each cluster reads as
    /// matching, missing or changed from the key file and the agent's
    /// state directory, and `fstp-backup` exit status 6 and 7 become the
    /// plain refusal of `fstp-admin backup`. Any other status stays a
    /// failed step.
    #[test]
    fn f044_backup_says_a_changed_key_in_plain_words() {
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-key-pin-{}",
            crate::pki::random_hex(8).unwrap_or_default()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{0}/state","etc":"{0}/etc","bin":"{0}/bin"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        let c = Cluster::App;
        assert_eq!(key_pin(&layout, c), KeyPin::NoKey);
        let creds = layout.creds("backup-app");
        std::fs::create_dir_all(&creds).unwrap();
        std::fs::create_dir_all(layout.backup_state(c)).unwrap();
        std::fs::write(creds.join(KEY_FILE), b"synthetic key file").unwrap();
        assert_eq!(key_pin(&layout, c), KeyPin::Missing);
        let pin = format!(
            "{}\n",
            crate::pki::hex(&fstp_crypto::sha256(b"synthetic key file"))
        );
        std::fs::write(layout.backup_state(c).join(KEY_PIN), &pin).unwrap();
        assert_eq!(key_pin(&layout, c), KeyPin::Pinned);
        std::fs::write(creds.join(KEY_FILE), b"a replaced key file").unwrap();
        assert_eq!(key_pin(&layout, c), KeyPin::Changed);
        std::fs::write(layout.backup_state(c).join(KEY_PIN), "garbled").unwrap();
        assert_eq!(key_pin(&layout, c), KeyPin::Changed);
        let bin = PathBuf::from("/bin/fstp-backup");
        assert_eq!(
            backup_fail(c, RunFail::Exit(bin.clone(), Some(6))),
            Fail::BackupKey("app", KeyPin::Changed)
        );
        assert_eq!(
            backup_fail(c, RunFail::Exit(bin.clone(), Some(7))),
            Fail::BackupKey("app", KeyPin::Missing)
        );
        assert_eq!(
            backup_fail(c, RunFail::Exit(bin.clone(), Some(1))),
            Fail::Step("backup", Cause::Run(RunFail::Exit(bin, Some(1))))
        );
        let (what, next) = crate::fail::backup_key_said(KeyPin::Changed);
        assert!(what.contains("not the ones fstp-admin made"), "{what}");
        assert!(what.contains("Nothing was uploaded"), "{what}");
        // ADR-012 "Decisions of 2026-12-21", item 6: one command goes on.
        assert!(next.contains("fstp-admin rekey-backup"), "{next}");
        assert!(next.contains("app or vault"), "{next}");
        let (what, next) = crate::fail::backup_key_said(KeyPin::Missing);
        assert!(what.contains("no pin"), "{what}");
        assert!(next.contains("fstp-admin setup"), "{next}");
        assert_eq!(Fail::BackupKey("app", KeyPin::Changed).code(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-028 record of lane `m10/backup-pitr`: `restore` takes an
    /// optional `--to <time>`. A malformed time is refused before any
    /// configuration is read, with exit status 2. The target reaches
    /// `fstp-backup restore` as Unix seconds after the other arguments.
    #[test]
    fn adr028_pitr_restore_takes_an_optional_target() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        for bad in ["2026-11-24", "2026-11-24T10:00:00+01:00", "yesterday"] {
            let args = s(&["--config", "/nonexistent/fstp.json", "restore", "--to", bad]);
            assert_eq!(crate::main_with(&args), crate::fail::USAGE, "{bad}");
        }
        assert_eq!(
            restore_args(Path::new("/x/app.restored-1"), Some(1_795_514_400)),
            vec![
                std::ffi::OsString::from("restore"),
                "/x/app.restored-1".into(),
                "--to".into(),
                "1795514400".into()
            ]
        );
        assert_eq!(restore_args(Path::new("/x/d"), None).len(), 2);
    }

    /// ADR-028 record of lane `m10/backup-pitr`, row "Refusals": a time in
    /// the future, a time not after the oldest backup of either database,
    /// and a database with no backup are refused, each with its reason.
    /// The earliest time that works is the later of the two oldest
    /// backups, plus one second.
    #[test]
    fn adr012_pitr_time_refusals_name_the_earliest_time() {
        let tag = fstp_crypto::random_array::<6>().unwrap_or([7; 6]);
        let dir = std::env::temp_dir().join(format!(
            "fstp-pitr-admin-{}",
            tag.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{s}","etc":"{e}"}}}}"#,
            s = dir.join("state").display(),
            e = dir.join("etc").display(),
        );
        let layout = Layout::new(crate::config::decode(cfg.as_bytes()).expect("config"));
        let now = 1_795_514_400;
        assert_eq!(
            check_target(&layout, now, now),
            Err(Fail::Time(TimeRefusal::NoBackup))
        );
        let id = "ab".repeat(16);
        for (c, times) in [(Cluster::App, [100u64, 300]), (Cluster::Vault, [200, 400])] {
            let d = layout.backup_state(c);
            std::fs::create_dir_all(&d).expect("dir");
            let text: String = times.iter().map(|t| format!("{id} {id} {t} 5\n")).collect();
            std::fs::write(d.join("base-backups.index"), text).expect("index");
        }
        assert_eq!(backup_times(&layout, Cluster::Vault), vec![200, 400]);
        assert_eq!(
            check_target(&layout, now + 1, now),
            Err(Fail::Time(TimeRefusal::Future))
        );
        assert_eq!(
            check_target(&layout, 200, now),
            Err(Fail::Time(TimeRefusal::BeforeOldest(201)))
        );
        assert_eq!(check_target(&layout, 201, now), Ok(()));
        assert_eq!(check_target(&layout, now, now), Ok(()));
        assert_eq!(Fail::Time(TimeRefusal::BeforeOldest(201)).code(), 2);
        assert_eq!(Fail::Time(TimeRefusal::ArchiveEndsFirst).code(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-004 record of lane L16: the copy id stands in bytes 26 to 41 of
    /// the clear header.
    #[test]
    fn adr004_l16_copy_id_is_read_from_the_header() {
        let mut h = b"FKX1".to_vec();
        h.extend_from_slice(&[0u8; 22]);
        h.extend_from_slice(&[0xab; 16]);
        h.extend_from_slice(&[0u8; 8]);
        assert_eq!(copy_id(&h).as_deref(), Some("ab".repeat(16).as_str()));
        assert_eq!(copy_id(b"XXXX"), None);
    }

    /// F-044, TH-51, ADR-012 "Decisions of 2026-12-21" item 6 (decided by
    /// Daniel on 2026-12-21, option c): `rekey-backup` moves both key
    /// files of one database into a dated folder beside them and leaves
    /// the other database alone. It refuses without a key file, and never
    /// moves a file into a folder that exists.
    #[test]
    fn f044_rekey_retires_both_key_files_into_a_dated_folder() {
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-rekey-{}",
            crate::pki::random_hex(8).unwrap_or_default()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{0}/state","etc":"{0}/etc","bin":"{0}/bin"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        let at = 1_797_847_200;
        let app = layout.creds("backup-app");
        let vault = layout.creds("backup-vault");
        let folder = app.join("retired-2026-12-21T10-00-00Z");

        assert!(matches!(
            retire_keys(&layout, Cluster::App, at),
            Err(Fail::Waits(_))
        ));
        assert!(!folder.exists(), "nothing made without a key file");

        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(app.join(KEY_FILE), b"old app key").unwrap();
        std::fs::write(app.join(WRITER_FILE), b"old app writer").unwrap();
        std::fs::write(vault.join(KEY_FILE), b"vault key").unwrap();
        assert_eq!(retire_keys(&layout, Cluster::App, at).unwrap(), folder);
        assert_eq!(
            std::fs::read(folder.join(KEY_FILE)).unwrap(),
            b"old app key"
        );
        assert_eq!(
            std::fs::read(folder.join(WRITER_FILE)).unwrap(),
            b"old app writer"
        );
        assert!(!app.join(KEY_FILE).exists() && !app.join(WRITER_FILE).exists());
        assert_eq!(std::fs::read(vault.join(KEY_FILE)).unwrap(), b"vault key");

        std::fs::write(app.join(KEY_FILE), b"new app key").unwrap();
        std::fs::write(app.join(WRITER_FILE), b"new app writer").unwrap();
        assert!(retire_keys(&layout, Cluster::App, at).is_err());
        assert_eq!(std::fs::read(app.join(KEY_FILE)).unwrap(), b"new app key");
        assert_eq!(
            std::fs::read(folder.join(KEY_FILE)).unwrap(),
            b"old app key"
        );

        // A key file from before lane m10/backup-format has no writer key.
        let later = app.join("retired-2026-12-21T10-00-01Z");
        assert_eq!(
            retire_keys(&layout, Cluster::Vault, at + 1).ok(),
            Some(vault.join("retired-2026-12-21T10-00-01Z"))
        );
        assert!(!vault.join(KEY_FILE).exists());
        assert!(!later.exists(), "the app database is left alone");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// ADR-012 "Decisions of 2026-12-21" item 6: `rekey-backup` ends with
    /// the custodian's copy of the new key file. When that upload fails,
    /// the new keys and their base backup stay, and the command fails, so
    /// the operator does not read a finished rekey while the copy is owed.
    /// The stand-in `fstp-backup` makes keys, backs up, and refuses
    /// `publish-key`.
    #[test]
    fn adr012_rekey_fails_while_the_custodian_copy_is_owed() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-rekey-publish-{}",
            crate::pki::random_hex(8).unwrap_or_default()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{0}/state","etc":"{0}/etc","bin":"{0}/bin"}},
            "backup":{{"endpoint":"localhost","region":"gra","bucket":"fstp-b"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        let creds = layout.creds("backup-app");
        std::fs::create_dir_all(&creds).unwrap();
        std::fs::create_dir_all(layout.admin_dir()).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(creds.join(KEY_FILE), b"old key").unwrap();
        std::fs::write(creds.join(WRITER_FILE), b"old writer").unwrap();
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             init-keys) printf new > '{0}/{KEY_FILE}'; printf w > '{0}/{WRITER_FILE}' ;;\n\
             base-backup) exit 0 ;;\n\
             *) exit 1 ;;\nesac\n",
            creds.display()
        );
        let bin = layout.bin("fstp-backup");
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let r = rekey_backup(&layout, Cluster::App);
        assert!(
            matches!(r, Err(Fail::Step("custodian key copy", _))),
            "{r:?}"
        );
        assert_eq!(std::fs::read(creds.join(KEY_FILE)).unwrap(), b"new");
        assert!(key_copy_owed(&layout, Cluster::App));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// ADR-012 "Decisions of 2026-12-21" item 6: when `init-keys` fails,
    /// the old pin still stands, so `rekey-backup` puts the old key files
    /// back in place of any partial new one, and the backup agent goes on
    /// with them. The stand-in `fstp-backup` writes a partial writer key
    /// and fails.
    #[test]
    fn adr012_rekey_puts_the_old_keys_back_when_init_keys_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "fstp-admin-rekey-init-{}",
            crate::pki::random_hex(8).unwrap_or_default()
        ));
        let cfg = format!(
            r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu",
            "mail":{{"relay":"smtp.example.eu","username":"cell"}},
            "services":"direct",
            "paths":{{"state":"{0}/state","etc":"{0}/etc","bin":"{0}/bin"}},
            "backup":{{"endpoint":"localhost","region":"gra","bucket":"fstp-b"}}}}"#,
            root.display()
        );
        let layout =
            Layout::new(crate::config::decode(cfg.as_bytes()).unwrap_or_else(|_| panic!("config")));
        let creds = layout.creds("backup-vault");
        std::fs::create_dir_all(&creds).unwrap();
        std::fs::create_dir_all(layout.admin_dir()).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(creds.join(KEY_FILE), b"old key").unwrap();
        std::fs::write(creds.join(WRITER_FILE), b"old writer").unwrap();
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             init-keys) printf partial > '{0}/{WRITER_FILE}'; exit 1 ;;\n\
             *) exit 1 ;;\nesac\n",
            creds.display()
        );
        let bin = layout.bin("fstp-backup");
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let r = rekey_backup(&layout, Cluster::Vault);
        assert!(matches!(r, Err(Fail::Step(REKEY, _))), "{r:?}");
        assert_eq!(std::fs::read(creds.join(KEY_FILE)).unwrap(), b"old key");
        assert_eq!(
            std::fs::read(creds.join(WRITER_FILE)).unwrap(),
            b"old writer"
        );
        let retired = std::fs::read_dir(&creds)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("retired-"))
            .count();
        assert_eq!(retired, 0, "the emptied folder is removed");
        let _ = std::fs::remove_dir_all(&root);
    }
}
