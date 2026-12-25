//! ADR-028 requires a successful service stop before switching releases.

#![allow(clippy::unwrap_used, reason = "test fixture")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

#[test]
fn adr028_stop_reports_unit_failures_to_the_upgrade_parent() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stop-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("host.json");
    fs::write(&config, format!(r#"{{"domain":"grants.example.eu","operator_email":"admin@example.eu","mail":{{"relay":"smtp.example.eu","username":"cell"}},"paths":{{"state":"{}"}}}}"#, dir.display())).unwrap();
    let tool = dir.join("systemctl");
    fs::write(
        &tool,
        "#!/bin/sh\n[ \"$1\" = show ] && { echo inactive; exit 0; }\necho \"$*\"\n[ \"$1\" = is-active ] && exit 3\nexit \"$UNIT_EXIT\"\n",
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |code: &str| {
        Command::new(env!("CARGO_BIN_EXE_fstp-admin"))
            .arg("--config")
            .arg(&config)
            .arg("stop")
            .env("PATH", &dir)
            .env("UNIT_EXIT", code)
            .output()
            .unwrap()
            .status
    };
    assert!(!run("7").success());
    let log = dir.join("admin/logs/fstp-admin.log");
    assert_eq!(
        fs::read_to_string(&log).unwrap(),
        "stop fstp-edge.service\n"
    );
    assert!(run("0").success());
    fs::remove_file(tool).unwrap();
    assert!(!run("0").success());
    fs::remove_dir_all(dir).unwrap();
}
