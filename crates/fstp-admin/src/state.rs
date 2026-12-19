//! The admin's own record of a host (ADR-028 "Setup is resumable").
//!
//! One text file, `<state>/admin/state`, with one `key value` pair per
//! line. It holds the cell id, the done steps and the applied migration
//! versions. It never holds a secret. Each write replaces the file
//! atomically.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The admin state of a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    path: PathBuf,
    pairs: BTreeMap<String, String>,
}

/// The seconds since the Unix epoch, or 0 before it.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The longest state file read.
const MAX_STATE_LEN: u64 = 1 << 20;

fn valid(word: &str) -> bool {
    !word.is_empty() && word.len() <= 256 && word.bytes().all(|b| b.is_ascii_graphic())
}

impl State {
    /// Loads the state at `path`, or an empty state when the file does
    /// not exist yet. Malformed lines are dropped.
    ///
    /// # Errors
    ///
    /// The I/O error of a file that exists and does not read.
    pub fn load(path: &Path) -> std::io::Result<State> {
        let mut pairs = BTreeMap::new();
        match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(m) if m.len() > MAX_STATE_LEN => {
                return Err(std::io::Error::other("the state file is too long"));
            }
            Ok(_) => {
                let text = std::fs::read_to_string(path)?;
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(' ')
                        && valid(k)
                        && valid(v)
                    {
                        pairs.insert(k.to_owned(), v.to_owned());
                    }
                }
            }
        }
        Ok(State {
            path: path.to_owned(),
            pairs,
        })
    }

    /// The value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.get(key).map(String::as_str)
    }

    /// Sets `key` and writes the file.
    ///
    /// # Errors
    ///
    /// An invalid key or value, or the I/O error of the write.
    pub fn set(&mut self, key: &str, value: &str) -> std::io::Result<()> {
        if !valid(key) || !valid(value) {
            return Err(std::io::Error::other("a state word is not printable ASCII"));
        }
        self.pairs.insert(key.to_owned(), value.to_owned());
        self.save()
    }

    /// Removes `key` and writes the file.
    ///
    /// # Errors
    ///
    /// The I/O error of the write.
    pub fn remove(&mut self, key: &str) -> std::io::Result<()> {
        if self.pairs.remove(key).is_some() {
            self.save()?;
        }
        Ok(())
    }

    /// Whether the step `name` is recorded as done.
    #[must_use]
    pub fn done(&self, name: &str) -> bool {
        self.get(&format!("step.{name}")).is_some()
    }

    /// Records the step `name` as done now.
    ///
    /// # Errors
    ///
    /// The I/O error of the write.
    pub fn mark(&mut self, name: &str) -> std::io::Result<()> {
        self.set(&format!("step.{name}"), &now_secs().to_string())
    }

    /// Records the step `name` as done now and sets `key` to `value`,
    /// in one write.
    ///
    /// # Errors
    ///
    /// An invalid key or value, or the I/O error of the write. Then
    /// neither is recorded, in the file or in this state.
    pub fn mark_and_set(&mut self, name: &str, key: &str, value: &str) -> std::io::Result<()> {
        let step = format!("step.{name}");
        if !valid(&step) || !valid(key) || !valid(value) {
            return Err(std::io::Error::other("a state word is not printable ASCII"));
        }
        let before = self.pairs.clone();
        self.pairs.insert(step, now_secs().to_string());
        self.pairs.insert(key.to_owned(), value.to_owned());
        let saved = self.save();
        if saved.is_err() {
            self.pairs = before;
        }
        saved
    }

    fn save(&self) -> std::io::Result<()> {
        let mut text = String::new();
        for (k, v) in &self.pairs {
            text.push_str(k);
            text.push(' ');
            text.push_str(v);
            text.push('\n');
        }
        write_atomic(&self.path, text.as_bytes(), 0o600)
    }
}

/// Writes `bytes` to `path` through a temporary file and a rename, with
/// `mode`, creating the parent directory.
///
/// # Errors
///
/// The I/O error of any step.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("a path has no parent"))?;
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// Copies the file `from` to `to` as [`write_atomic`] writes, with `mode`.
/// The bytes go file to file through [`std::io::copy`], which runs in the
/// kernel on Linux, so a secret never sits in a buffer of this process
/// there (ADR-028 record of lane `m10/guard-key`, part 3).
///
/// # Errors
///
/// The I/O error of any step.
pub fn copy_atomic(from: &Path, to: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = to
        .parent()
        .ok_or_else(|| std::io::Error::other("a path has no parent"))?;
    std::fs::create_dir_all(dir)?;
    let mut src = std::fs::File::open(from)?;
    let mut tmp = to.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let copied = std::io::copy(&mut src, &mut f).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, to)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    /// ADR-028 "Setup is resumable": a done step survives a reload.
    #[test]
    fn adr028_done_steps_survive_a_reload() {
        let dir = std::env::temp_dir().join(format!("fstp-admin-state-{}", std::process::id()));
        let path = dir.join("state");
        let mut s = State::load(&path).unwrap();
        assert!(!s.done("pki"));
        s.mark("pki").unwrap();
        s.set("cell", "00112233445566778899aabbccddeeff").unwrap();
        assert!(s.set("bad key", "x").is_err());
        let back = State::load(&path).unwrap();
        assert!(back.done("pki"));
        assert_eq!(back.get("cell"), Some("00112233445566778899aabbccddeeff"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fstp-admin-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// ADR-028 "Simple key backup": a step and a value recorded together
    /// both survive a reload.
    #[test]
    fn adr028_mark_and_set_records_both() {
        let dir = scratch("both");
        let path = dir.join("state");
        let mut s = State::load(&path).unwrap();
        s.mark_and_set("copied", "copied.at", "17").unwrap();
        let back = State::load(&path).unwrap();
        assert!(back.done("copied"));
        assert_eq!(back.get("copied.at"), Some("17"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-028 "Simple key backup": an invalid value records neither.
    #[test]
    fn adr028_mark_and_set_refuses_an_invalid_word() {
        let dir = scratch("invalid");
        let path = dir.join("state");
        let mut s = State::load(&path).unwrap();
        assert!(s.mark_and_set("copied", "copied.at", "").is_err());
        assert!(s.mark_and_set("copied", "bad key", "1").is_err());
        assert!(!s.done("copied"));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-028 "Simple key backup": a failed write records neither, in
    /// the file or in memory.
    #[test]
    fn adr028_mark_and_set_failed_write_records_neither() {
        let dir = scratch("unwritten");
        let mut s = State::load(&dir.join("sub").join("state")).unwrap();
        std::fs::write(dir.join("sub"), b"x").unwrap();
        assert!(s.mark_and_set("copied", "copied.at", "17").is_err());
        assert!(!s.done("copied"));
        assert_eq!(s.get("copied.at"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
