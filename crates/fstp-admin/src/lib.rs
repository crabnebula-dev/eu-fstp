//! `fstp-admin`: the one operator command of a host (ADR-028).
//!
//! One configuration file, `/etc/fstp/fstp.json`, and one command:
//!
//! ```text
//! fstp-admin setup                      set up or resume; safe to run again
//! fstp-admin status                     what runs, and the next thing to do
//! fstp-admin report                     the status file of the web page System
//! fstp-admin start | stop               every service, in order
//! fstp-admin renew                      certificates near their end, and the route pins
//! fstp-admin backup | restore           base backups of both databases
//! fstp-admin drill                      the monthly restore drill into a scratch copy
//! fstp-admin witness-copy               copy the witness records off the host; a timer runs it
//! fstp-admin restore --to <time>        both databases to a time, like 2026-11-24T10:00:00Z (UTC)
//! fstp-admin rekey-backup <app|vault>  new backup keys for one database, the old ones kept aside
//! fstp-admin backup-keys <dir>          the off-host copy of the custody entries and their passphrases
//! fstp-admin pair-custodian <host>      pair the second custodian (once, on the pilot)
//! fstp-admin custodian <file>           install the second custodian (on its machine)
//! fstp-admin restore-keys <dir>         after a host loss: put the keys back
//! fstp-admin verify [<account> [<file>]] record the admins' checked IDs
//! fstp-admin admins                   list the tenant admins' accounts
//! fstp-admin erase-identity <account>   erase an identity in the vault
//! fstp-admin route add <file> | remove <cell> | list
//! fstp-admin upgrade <tarball> --sums <SHA256SUMS>   back up and switch to a downloaded release
//! fstp-admin upgrade <tarball> --sha256 <hex>        the same, with the tarball's SHA-256
//! fstp-admin rollback <version>         switch back to an installed release
//! fstp-admin releases                   the installed releases
//! ```
//!
//! `--config <path>` or `FSTP_ADMIN_CONFIG` names another configuration
//! file. Exit codes: [`fail`].

pub mod archive;
pub mod cellcmd;
pub mod config;
pub mod custodian;
pub mod declare;
pub mod drill;
pub mod fail;
pub mod layout;
pub mod ops;
pub mod pg;
pub mod pitr;
pub mod pki;
pub mod render;
pub mod route;
pub mod say;
pub mod setup;
pub mod stack;
pub mod state;
pub mod status;
pub mod sums;
pub mod svc;
pub mod upgrade;
pub mod witness;

#[cfg(test)]
#[path = "../tests/support/script.rs"]
mod script;

use std::path::{Path, PathBuf};

use crate::fail::{Fail, OK};
use crate::layout::Layout;
use crate::say::{Part, out};

/// The default configuration file.
pub const DEFAULT_CONFIG: &str = "/etc/fstp/fstp.json";

/// Prints the command summary.
pub fn usage() {
    for line in [
        "Usage: fstp-admin [--config <file>] <command>",
        "",
        "  setup                      set up this host, or continue; safe to run again",
        "  status                     what runs, and the one next thing to do",
        "  report                     write the status file of the web page System; a timer runs it",
        "  start | stop               start or stop every service",
        "  renew                      renew certificates near their end and update the route",
        "  backup                     back up both databases now",
        "  restore                    restore both databases from their newest backups",
        "  drill                      test that the backups restore and open, in a scratch copy",
        "  witness-copy               copy the new witness records to the object stores; a timer runs it every minute",
        "  restore --to <time>        restore both databases to a time in UTC, like 2026-11-24T10:00:00Z",
        "  rekey-backup <app|vault>   new backup keys for one database after its keys changed; the old ones are kept",
        "  backup-keys <dir>          copy the sealed keys and their passphrases off the host, for example to a USB stick",
        "  pair-custodian <host>      pair this host with its second custodian (once)",
        "  custodian <file>           on the custodian machine: install it from the pairing file",
        "  restore-keys <dir>         after losing a host: put the keys back from the copies or the custodian",
        "  verify [<account> [<file>]] record that you checked an admin's ID in person",
        "  admins                     list the tenant admins' account ids (stops the cell briefly)",
        "  erase-identity <account>   erase one person's identity in the vault",
        "  route add <file> | route remove <cell id> | route list",
        "  upgrade <tarball> --sums <SHA256SUMS>   back up and switch to a release you downloaded",
        "  upgrade <tarball> --sha256 <hex>        the same, with the tarball's SHA-256",
        "  rollback <version>         switch back to an installed release",
        "  releases                   list the installed releases",
        "",
        "The configuration file is /etc/fstp/fstp.json unless --config or FSTP_ADMIN_CONFIG names another.",
    ] {
        say::err(&[Part::T(line)]);
    }
}

fn load(path: &Path) -> Result<Layout, Fail> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return Err(Fail::NoConfig(path.to_owned())),
    };
    config::decode(&bytes)
        .map(Layout::new)
        .map_err(|e| Fail::Config(path.to_owned(), e))
}

/// Asks the four questions of a new host and writes the starter file.
fn ask_config(path: &Path) -> Result<(), Fail> {
    out(&[Part::T(
        "No configuration yet. Four questions, then setup starts.",
    )]);
    let domain = say::ask("1. The platform's domain, for example grants.example.eu: ")
        .ok_or_else(|| Fail::NoConfig(path.to_owned()))?;
    let email = say::ask("2. The first admin's email address: ")
        .ok_or_else(|| Fail::NoConfig(path.to_owned()))?;
    let relay = say::ask("3. The mail relay's host name, for example smtp.example.eu: ")
        .ok_or_else(|| Fail::NoConfig(path.to_owned()))?;
    let user = say::ask("4. The mail relay's user name: ")
        .ok_or_else(|| Fail::NoConfig(path.to_owned()))?;
    let text = config::starter(&domain, &email, &relay, &user);
    config::decode(text.as_bytes()).map_err(|e| Fail::Config(path.to_owned(), e))?;
    state::write_atomic(path, text.as_bytes(), 0o600)
        .map_err(|_| Fail::Missing(path.to_owned(), "a writable configuration directory"))?;
    out(&[
        Part::T("Wrote "),
        Part::P(path),
        Part::T(". Put the relay password in /etc/fstp/mail.password."),
    ]);
    Ok(())
}

fn verify(layout: &Layout, account: Option<&str>, file: Option<&str>) -> Result<(), Fail> {
    let mut st = state::State::load(&layout.admin_dir().join("state"))
        .map_err(|_| Fail::Step("verify", fail::Cause::Io))?;
    cellcmd::verify(layout, &mut st, account, file.map(Path::new))?;
    if cellcmd::verified_count(&st) >= 2 {
        st.mark("first-admin-verified")
            .map_err(|_| Fail::Step("verify", fail::Cause::Io))?;
        out(&[Part::T(
            "Both admins are verified. Next, on the web: the admins finish the checklist on Onboarding summary.",
        )]);
    }
    Ok(())
}

/// Runs `op`, then writes the host status file the System page reads
/// (ADR-028 record of lane L20), whether `op` succeeded or not.
fn after(l: &Layout, op: fn(&Layout) -> Result<(), Fail>) -> Result<u8, Fail> {
    let r = op(l);
    status::report_quietly(l);
    r.map(|()| OK)
}

/// Runs `op` on `tarball` and the SHA-256 that `option` and `value`
/// give for it. Returns the exit code.
fn upgrade_with(
    tarball: &str,
    option: &str,
    value: &str,
    op: impl FnOnce(&Path, upgrade::Digest) -> u8,
) -> Result<u8, Fail> {
    let check = sums::Check::of(option, value).ok_or(Fail::Usage)?;
    let tarball = Path::new(tarball);
    Ok(match sums::digest(tarball, check) {
        Ok(d) => op(tarball, d),
        Err(code) => code,
    })
}

/// `explicit` says that `--config` or `FSTP_ADMIN_CONFIG` named
/// `config_path`. For upgrade, an explicit configuration path must exist.
fn dispatch(
    config_path: &Path,
    explicit: bool,
    args: &[String],
    defaults: &upgrade::Places,
    is_custodian: impl FnOnce() -> bool,
) -> Result<u8, Fail> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    // A second custodian's machine has no configuration file.
    if words.first() == Some(&"upgrade")
        && !explicit
        && config_path
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return match words.as_slice() {
            ["upgrade", tarball, option, value] => {
                upgrade_with(tarball, option, value, |tarball, digest| {
                    if is_custodian() {
                        upgrade::upgrade_custodian(tarball, digest)
                    } else {
                        upgrade::first_install(defaults, tarball, digest)
                    }
                })
            }
            _ => Err(Fail::Usage),
        };
    }
    if words.first() == Some(&"setup") && !config_path.exists() {
        ask_config(config_path)?;
    }
    let need = || load(config_path);
    match words.as_slice() {
        ["setup"] => setup::run(&need()?).map(|()| OK),
        ["status"] => Ok(status::run(&need()?)),
        ["report"] => status::report(&need()?).map(|()| OK),
        ["start"] => ops::start(&need()?).map(|()| OK),
        ["stop"] => ops::stop(&need()?).map(|()| OK),
        ["renew"] => after(&need()?, ops::renew),
        ["backup"] => after(&need()?, ops::backup),
        ["drill"] => after(&need()?, drill::run),
        // ADR-012 "Decisions of 2026-12-21", item 6.
        ["rekey-backup", db] => {
            let c: layout::Cluster = db.parse().map_err(|_| Fail::Usage)?;
            let l = need()?;
            let r = ops::rekey_backup(&l, c);
            status::report_quietly(&l);
            r.map(|()| OK)
        }
        ["witness-copy"] => witness::copy(&need()?).map(|()| OK),
        ["restore"] => ops::restore(&need()?, None).map(|()| OK),
        // ADR-028 record of lane `m10/backup-pitr`.
        ["restore", "--to", time] => {
            let t = pitr::parse_time(time).ok_or(Fail::Time(fail::TimeRefusal::Format))?;
            ops::restore(&need()?, Some(t)).map(|()| OK)
        }
        ["backup-keys", dest] => {
            let l = need()?;
            let mut st = state::State::load(&l.admin_dir().join("state"))
                .map_err(|_| Fail::Step("key copy", fail::Cause::Io))?;
            let r = ops::backup_keys(&l, &mut st, &PathBuf::from(dest));
            status::report_quietly(&l);
            r.map(|()| OK)
        }
        ["pair-custodian", host] => {
            let l = need()?;
            let r = custodian::pair(&l, config_path, host);
            status::report_quietly(&l);
            r.map(|()| OK)
        }
        ["custodian", file] => custodian::install(Path::new(file)).map(|()| OK),
        ["restore-keys", dir] => custodian::restore_keys(&need()?, Path::new(dir)).map(|()| OK),
        ["verify"] => verify(&need()?, None, None).map(|()| OK),
        ["verify", account] => verify(&need()?, Some(account), None).map(|()| OK),
        ["verify", account, file] => verify(&need()?, Some(account), Some(file)).map(|()| OK),
        ["admins"] => {
            let l = need()?;
            let mut st = state::State::load(&l.admin_dir().join("state"))
                .map_err(|_| Fail::Step("admins", fail::Cause::Io))?;
            for a in cellcmd::refresh_admins(&l, &mut st, true)? {
                out(&[Part::Name(&a)]);
            }
            Ok(OK)
        }
        ["erase-identity", account] => {
            let l = need()?;
            let r = cellcmd::erase_identity(&l, account);
            status::report_quietly(&l);
            r.map(|()| OK)
        }
        ["route", "list"] => {
            let l = need()?;
            for r in route::list(&l)? {
                out(&[
                    Part::Name(&r.host),
                    Part::T("  cell "),
                    Part::Name(&r.cell),
                    Part::T("  app "),
                    Part::Name(&r.app),
                    Part::T("  vault "),
                    Part::Name(&r.vault),
                ]);
            }
            Ok(OK)
        }
        ["route", "add", file] => {
            let l = need()?;
            let m = svc::Manager::new(&l);
            for r in route::read_file(Path::new(file))? {
                route::add(&l, &m, &r)?;
                out(&[Part::T("  done     route of "), Part::Name(&r.host)]);
            }
            Ok(OK)
        }
        ["route", "remove", cell] => {
            let l = need()?;
            if cell.len() != 32 || !cell.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Fail::Usage);
            }
            let removed = route::remove(&l, &svc::Manager::new(&l), cell)?;
            out(&[Part::T(if removed {
                "  done     route removed"
            } else {
                "  skipped  no route of that cell"
            })]);
            Ok(OK)
        }
        ["upgrade", tarball, option, value] => {
            let l = need()?;
            upgrade_with(tarball, option, value, |t, d| {
                upgrade::upgrade_file(config_path, &l, t, d)
            })
        }
        ["rollback", version] => Ok(upgrade::run_rollback(config_path, &need()?, version)),
        ["releases"] => Ok(upgrade::run_releases(&need()?)),
        _ => Err(Fail::Usage),
    }
}

/// Runs the command line `args` (without the program name) and returns
/// the exit code.
#[must_use]
pub fn main_with(args: &[String]) -> u8 {
    let (config_path, explicit, rest) = match args {
        [flag, path, rest @ ..] if flag == "--config" => (PathBuf::from(path), true, rest),
        rest => match std::env::var_os("FSTP_ADMIN_CONFIG") {
            Some(path) => (PathBuf::from(path), true, rest),
            None => (PathBuf::from(DEFAULT_CONFIG), false, rest),
        },
    };
    match dispatch(
        &config_path,
        explicit,
        rest,
        &upgrade::Custodian::places(),
        || upgrade::Custodian::here(&config_path),
    ) {
        Ok(code) => code,
        Err(f) => {
            fail::report(&f);
            f.code()
        }
    }
}
