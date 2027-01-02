//! Executable scripts for tests, shared by the unit and integration tests.

use std::path::Path;
use std::process::Command;

/// Writes the executable script `path` holding `text`, from a child
/// process.
///
/// Linux refuses to run a file that any process holds open for writing
/// (`ETXTBSY`). A test that writes the script itself can lose that race:
/// another test thread that starts a program meanwhile hands the open
/// descriptor to its child, which keeps it until its own exec. Here the
/// descriptor only ever exists in a shell that has exited on return.
pub(crate) fn write_script(path: &Path, text: &str) {
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"printf %s "$2" > "$1" && chmod 755 "$1""#)
        .arg("sh")
        .arg(path)
        .arg(text)
        .status()
        .unwrap();
    assert!(status.success(), "{}: {status}", path.display());
}
