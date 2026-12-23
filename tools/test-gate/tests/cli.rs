//! The command line of test-gate, as the CI test step calls it: once per
//! `cargo test` invocation, with the exit status of that invocation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

const PASSED: &str = "     Running tests/a.rs (target/debug/deps/a-0123abcd)\n\
     test one ... ok\ntest result: ok. 1 passed; 0 failed\n";
const FAILED: &str = "     Running tests/a.rs (target/debug/deps/a-0123abcd)\n\
     test one ... ok\ntest two ... FAILED\ntest result: FAILED. 1 passed; 1 failed\n";
const NO_MATCH: &str = "error: no test target matches pattern `gone_*` in package `x`\n";

/// The exit code of test-gate over `log`, and what it printed.
fn gate(name: &str, log: &str, known_red: &str, exit: Option<&str>) -> (Option<i32>, String) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("log"), log).unwrap();
    std::fs::write(dir.join("red"), known_red).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_test-gate"));
    cmd.arg("--known-red").arg(dir.join("red")).arg("--partial");
    if let Some(e) = exit {
        cmd.args(["--cargo-exit", e]);
    }
    let out = cmd.arg(dir.join("log")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.code(), text)
}

/// A nonzero exit passes only when a known-red failure explains it.
#[test]
fn known_red_failures_alone_explain_a_cargo_failure() {
    let red = "a::two | seam | lane\n";
    assert_eq!(gate("ok", PASSED, "", Some("0")).0, Some(0));
    assert_eq!(gate("red", FAILED, red, Some("101")).0, Some(0));
    // Only 101 says that tests failed. A killed cargo leaves binaries unrun.
    for killed in ["137", "143", "1"] {
        assert_eq!(
            gate("killed", FAILED, red, Some(killed)).0,
            Some(1),
            "{killed}"
        );
    }
    let (code, text) = gate("unexplained", PASSED, "", Some("101"));
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("cargo test failed with status 101 and no failed test explains it"));
    assert_eq!(gate("new", FAILED, "", Some("101")).0, Some(1));
}

/// An invocation that cargo refuses to start fails on its own log. In one
/// log with the passing invocation after it, the exit status still tells.
#[test]
fn known_red_gate_fails_an_invocation_that_never_started() {
    assert_eq!(gate("alone", NO_MATCH, "", Some("101")).0, Some(1));
    let both = format!("{NO_MATCH}{PASSED}");
    assert_eq!(gate("both", &both, "", Some("101")).0, Some(1));
}

/// The exit status is not optional, so no caller can leave it out.
#[test]
fn known_red_gate_refuses_a_missing_or_malformed_exit_status() {
    assert_eq!(gate("missing", PASSED, "", None).0, Some(2));
    assert_eq!(gate("malformed", PASSED, "", Some("x")).0, Some(2));
}
