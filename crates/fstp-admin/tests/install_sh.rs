//! ADR-028 "Releases and upgrades", first install: `install.sh` at the top
//! of the repository, run with the real curl against a local HTTP stand-in
//! for GitHub (`FSTP_GITHUB_API` and `FSTP_GITHUB`), and a stand-in `id`.
//! Release downloads redirect, as GitHub's do. The release's `fstp-admin`
//! is a stand-in that logs its arguments.
//!
//! `install.sh` refuses anything but Linux on x86_64, so these tests do
//! nothing elsewhere.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

const ID: &str = "1432522352";
const API: &str = "https://api.github.com/repositories/1432522352";
const DL: &str = "https://github.com/crabnebula-dev/eu-fstp/releases/download";

fn supported() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

/// The stand-in GitHub: answers by URL path, and logs every path asked.
#[derive(Clone, Default)]
struct Github {
    routes: Arc<Mutex<HashMap<String, Answer>>>,
    log: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone)]
enum Answer {
    Body(Vec<u8>),
    Redirect(String),
}

impl Github {
    /// Serves on a loopback port and returns its base URL.
    fn start(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let me = self.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                me.answer(conn);
            }
        });
        base
    }

    fn answer(&self, mut conn: TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
        self.log.lock().unwrap().push(path.clone());
        let answer = self.routes.lock().unwrap().get(&path).cloned();
        let (status, location, body) = match answer {
            Some(Answer::Body(b)) => ("200 OK", String::new(), b),
            Some(Answer::Redirect(to)) => ("302 Found", format!("Location: {to}\r\n"), Vec::new()),
            None => ("404 Not Found", String::new(), Vec::new()),
        };
        let _ = write!(
            conn,
            "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = conn.write_all(&body);
    }
}

struct Site {
    dir: PathBuf,
    github: Github,
    base: String,
}

impl Site {
    fn new(tag: &str) -> Site {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fstp-install-sh-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["bin", "stage", "tmp"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let github = Github::default();
        let base = github.start();
        let site = Site { dir, github, base };
        site.root(true);
        site
    }

    fn tool(&self, name: &str, body: &str) {
        let path = self.dir.join("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn root(&self, yes: bool) {
        self.tool("id", if yes { "echo 0\n" } else { "echo 1000\n" });
    }

    /// Answers `url`, written as the real GitHub URL. Release downloads
    /// redirect to an asset path first.
    fn serve(&mut self, url: &str, body: &[u8]) {
        let path = Self::path(url);
        let mut routes = self.github.routes.lock().unwrap();
        if path.contains("/releases/download/") {
            let asset = format!("/assets/{}", routes.len());
            routes.insert(path, Answer::Redirect(format!("{}{asset}", self.base)));
            routes.insert(asset, Answer::Body(body.to_vec()));
        } else {
            routes.insert(path, Answer::Body(body.to_vec()));
        }
    }

    /// The stand-in's path of a real GitHub URL.
    fn path(url: &str) -> String {
        if let Some(rest) = url.strip_prefix("https://api.github.com") {
            format!("/api{rest}")
        } else {
            format!("/site{}", url.strip_prefix("https://github.com").unwrap())
        }
    }

    /// Serves the repository answer, pretty-printed as GitHub does for
    /// curl, with a parent repository and a description that name
    /// another repository.
    fn repository(&mut self, id: &str, full_name: &str) {
        let body = format!(
            "{{\n  \"id\": {id},\n  \"node_id\": \"R_1\",\n  \"name\": \"eu-fstp\",\n  \"full_name\": \"{full_name}\",\n  \"owner\": {{\n    \"login\": \"crabnebula-dev\",\n    \"id\": 1\n  }},\n  \"parent\": {{\n    \"id\": 5,\n    \"full_name\": \"evil/eu-fstp\"\n  }},\n  \"description\": \"say \\\"full_name\\\": \\\"evil/x\\\"\"\n}}\n"
        );
        self.serve(API, body.as_bytes());
    }

    /// Builds the tarball of release `tag`, whose `fstp-admin` logs its
    /// arguments and exits with `FSTP_TEST_EXIT`, and returns it with its SHA-256.
    fn tarball(&self, tag: &str) -> (Vec<u8>, String) {
        let top = self.dir.join("stage").join(format!("fstp-{tag}"));
        std::fs::create_dir_all(top.join("bin")).unwrap();
        let admin = top.join("bin/fstp-admin");
        std::fs::write(
            &admin,
            format!(
                "#!/bin/sh\necho \"{tag} $*\" >> \"{}\"\nexit ${{FSTP_TEST_EXIT:-0}}\n",
                self.admin_log().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = self.dir.join("stage").join(format!("{tag}.tar.gz"));
        let ok = Command::new("tar")
            .arg("-C")
            .arg(self.dir.join("stage"))
            .arg("-czf")
            .arg(&out)
            .arg(format!("fstp-{tag}"))
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let bytes = std::fs::read(&out).unwrap();
        let sum = Command::new("sha256sum").arg(&out).output().unwrap();
        let hex = String::from_utf8(sum.stdout).unwrap()[..64].to_owned();
        (bytes, hex)
    }

    /// Publishes `tag` with its tarball and `SHA256SUMS`, and returns the
    /// tarball's SHA-256.
    fn release(&mut self, tag: &str) -> String {
        let (bytes, hex) = self.tarball(tag);
        let name = format!("fstp-{tag}-x86_64-linux.tar.gz");
        self.serve(
            &format!("{DL}/{tag}/SHA256SUMS"),
            format!("{}  fstp-{tag}.cdx.json\n{hex}  {name}\n", "f".repeat(64)).as_bytes(),
        );
        self.serve(&format!("{DL}/{tag}/{name}"), &bytes);
        hex
    }

    fn list(&mut self, tags: &[&str]) {
        let items: Vec<String> = tags
            .iter()
            .map(|t| format!(r#"{{"url":"x","tag_name":"{t}","name":"{t}","draft":false}}"#))
            .collect();
        self.serve(
            &format!("{API}/releases?per_page=1"),
            format!("[{}]", items.join(",")).as_bytes(),
        );
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.command(env).arg(script()).args(args).output().unwrap()
    }

    /// Runs `text` as `curl ... | sh -s <args>` does.
    fn pipe(&self, text: &[u8], args: &[&str]) -> Output {
        let mut child = self
            .command(&[])
            .arg("-s")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(text).unwrap();
        child.wait_with_output().unwrap()
    }

    fn command(&self, env: &[(&str, &str)]) -> Command {
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("sh");
        cmd.env("PATH", path)
            .env("TMPDIR", self.dir.join("tmp"))
            .env("FSTP_GITHUB_API", format!("{}/api", self.base))
            .env("FSTP_GITHUB", format!("{}/site", self.base))
            .env_remove("FSTP_REPOSITORY_ID")
            .env_remove("FSTP_REPOSITORY");
        for proxy in ["http_proxy", "https_proxy", "all_proxy"] {
            cmd.env_remove(proxy).env_remove(proxy.to_uppercase());
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd
    }

    /// What the runs left in the temporary directory.
    fn leftovers(&self) -> usize {
        std::fs::read_dir(self.dir.join("tmp")).unwrap().count()
    }

    fn admin_log(&self) -> PathBuf {
        self.dir.join("admin.log")
    }

    fn admin_calls(&self) -> String {
        std::fs::read_to_string(self.admin_log()).unwrap_or_default()
    }

    /// The URLs asked for, written as the real GitHub URLs, without the
    /// asset paths that downloads redirect to.
    fn urls(&self) -> Vec<String> {
        self.github
            .log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|p| {
                p.strip_prefix("/api")
                    .map(|r| format!("https://api.github.com{r}"))
                    .or_else(|| {
                        p.strip_prefix("/site")
                            .map(|r| format!("https://github.com{r}"))
                    })
            })
            .collect()
    }

    fn assets_fetched(&self) -> usize {
        self.github
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with("/assets/"))
            .count()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn adr028_ci_install_sh_installs_the_most_recent_release_by_repository_id() {
    if !supported() {
        return;
    }
    let mut site = Site::new("newest");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    site.list(&["v0.10.0", "v0.10.0-pilot.1"]);
    let hex = site.release("v0.10.0");
    let o = site.run(&[], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let calls = site.admin_calls();
    assert!(calls.starts_with("v0.10.0 upgrade /"), "{calls}");
    assert!(
        calls
            .trim_end()
            .ends_with(&format!("/fstp-v0.10.0-x86_64-linux.tar.gz --sha256 {hex}")),
        "{calls}"
    );
    assert_eq!(
        site.urls(),
        [
            API.to_owned(),
            format!("{API}/releases?per_page=1"),
            format!("{DL}/v0.10.0/SHA256SUMS"),
            format!("{DL}/v0.10.0/fstp-v0.10.0-x86_64-linux.tar.gz"),
        ]
    );
    assert_eq!(
        site.assets_fetched(),
        2,
        "both downloads follow the redirect"
    );
}

#[test]
fn adr028_ci_install_sh_takes_a_named_release_and_follows_a_rename() {
    if !supported() {
        return;
    }
    let mut site = Site::new("named");
    // Compact JSON, as GitHub sends to other clients.
    site.serve(
        API,
        br#"{"id":1432522352,"full_name":"crabnebula-dev/eu-fstp","owner":{"login":"crabnebula-dev","id":1}}"#,
    );
    let hex = site.release("v0.1.0");
    let o = site.run(&["v0.1.0"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(site.admin_calls().contains(&hex));
    assert_eq!(site.urls()[0], API, "no release list for a named release");
    assert_eq!(site.urls().len(), 3);
}

#[test]
fn adr028_ci_install_sh_refuses_an_answer_about_another_repository() {
    if !supported() {
        return;
    }
    for (id, name) in [
        ("7", "crabnebula-dev/eu-fstp"),
        (ID, "../evil"),
        (ID, "evil"),
        (ID, ".x/eu-fstp"),
        (ID, "a/b/c"),
    ] {
        let mut site = Site::new("other");
        site.repository(id, name);
        site.list(&["v0.1.0"]);
        site.release("v0.1.0");
        let o = site.run(&[], &[]);
        assert!(!o.status.success(), "{id} {name}");
        assert!(
            stderr(&o).contains("Could not find repository"),
            "{}",
            stderr(&o)
        );
        assert_eq!(site.urls(), [API.to_owned()], "{id} {name}");
        assert_eq!(site.admin_calls(), "");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_a_bad_repository_id_before_any_request() {
    if !supported() {
        return;
    }
    for bad in ["0", "012", "12/../3", "1 2", "12345678901234567"] {
        let site = Site::new("badid");
        let o = site.run(&[], &[("FSTP_REPOSITORY_ID", bad)]);
        assert!(!o.status.success(), "{bad:?}");
        assert!(site.urls().is_empty(), "{bad:?}");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_a_tarball_that_does_not_match() {
    if !supported() {
        return;
    }
    let mut site = Site::new("mismatch");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    let (bytes, _) = site.tarball("v0.1.0");
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    site.serve(
        &format!("{DL}/v0.1.0/SHA256SUMS"),
        format!("{}  {name}\n", "0".repeat(64)).as_bytes(),
    );
    site.serve(&format!("{DL}/v0.1.0/{name}"), &bytes);
    let o = site.run(&["v0.1.0"], &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("does not match"), "{}", stderr(&o));
    assert_eq!(site.admin_calls(), "");
}

#[test]
fn adr028_ci_install_sh_refuses_sums_that_name_the_tarball_twice_or_not_at_all() {
    if !supported() {
        return;
    }
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    for sums in [
        |hex: &str, name: &str| format!("{hex}  {name}\n{hex} *{name}\n"),
        |hex: &str, _: &str| format!("{hex}  other.tar.gz\n"),
    ] {
        let mut site = Site::new("sums");
        site.repository(ID, "crabnebula-dev/eu-fstp");
        let (bytes, hex) = site.tarball("v0.1.0");
        site.serve(
            &format!("{DL}/v0.1.0/SHA256SUMS"),
            sums(&hex, name).as_bytes(),
        );
        site.serve(&format!("{DL}/v0.1.0/{name}"), &bytes);
        let o = site.run(&["v0.1.0"], &[]);
        assert!(!o.status.success());
        assert!(stderr(&o).contains("no line for"), "{}", stderr(&o));
        assert_eq!(site.admin_calls(), "");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_a_bad_version_and_a_user_other_than_root() {
    if !supported() {
        return;
    }
    let site = Site::new("version");
    for bad in ["latest", "v1.0", "v1.0.0/../x", "v1.0.0-"] {
        let o = site.run(&[bad], &[]);
        assert!(!o.status.success(), "{bad}");
        assert!(
            stderr(&o).contains("Could not find repository")
                || stderr(&o).contains("Not a release version")
        );
    }
    let mut site = Site::new("version2");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    for bad in ["latest", "v1.0", "v1.0.0/../x", "v1.0.0-"] {
        let o = site.run(&[bad], &[]);
        assert!(
            stderr(&o).contains("Not a release version"),
            "{bad}: {}",
            stderr(&o)
        );
    }
    assert_eq!(site.urls().len(), 4, "only the repository answer each time");
    site.root(false);
    let o = site.run(&["v0.1.0"], &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("as root"), "{}", stderr(&o));
}

#[test]
fn adr028_ci_install_sh_uses_a_repository_name_as_written() {
    if !supported() {
        return;
    }
    let mut site = Site::new("byname");
    let api = "https://api.github.com/repos/example-org/eu-fstp";
    let dl = "https://github.com/example-org/eu-fstp/releases/download";
    site.serve(
        &format!("{api}/releases?per_page=1"),
        br#"[{"tag_name":"v0.1.0","draft":false}]"#,
    );
    let (bytes, hex) = site.tarball("v0.1.0");
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    site.serve(
        &format!("{dl}/v0.1.0/SHA256SUMS"),
        format!("{hex}  {name}\n").as_bytes(),
    );
    site.serve(&format!("{dl}/v0.1.0/{name}"), &bytes);
    let o = site.run(&[], &[("FSTP_REPOSITORY", "example-org/eu-fstp")]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(site.admin_calls().contains(&hex));
    assert_eq!(
        site.urls(),
        [
            format!("{api}/releases?per_page=1"),
            format!("{dl}/v0.1.0/SHA256SUMS"),
            format!("{dl}/v0.1.0/{name}"),
        ],
        "no lookup by id"
    );
}

#[test]
fn adr028_ci_install_sh_refuses_a_bad_or_unknown_name_or_both_settings() {
    if !supported() {
        return;
    }
    for (env, says, urls) in [
        (
            vec![("FSTP_REPOSITORY", "a/b/c")],
            "Not a repository name",
            0,
        ),
        (
            vec![("FSTP_REPOSITORY", "../x")],
            "Not a repository name",
            0,
        ),
        (
            vec![("FSTP_REPOSITORY", "a/b"), ("FSTP_REPOSITORY_ID", ID)],
            "not both",
            0,
        ),
        (
            vec![("FSTP_REPOSITORY", "gone/repo")],
            "Could not find a published release of gone/repo",
            1,
        ),
    ] {
        let site = Site::new("badname");
        let o = site.run(&[], &env);
        assert!(!o.status.success(), "{env:?}");
        assert!(stderr(&o).contains(says), "{env:?}: {}", stderr(&o));
        assert_eq!(site.urls().len(), urls, "{env:?}");
        assert_eq!(site.admin_calls(), "");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_another_system_before_any_request() {
    if !supported() {
        return;
    }
    for (system, machine) in [("Darwin", "x86_64"), ("Linux", "aarch64")] {
        let site = Site::new("system");
        site.tool(
            "uname",
            &format!("[ \"$1\" = -s ] && echo {system} || echo {machine}\n"),
        );
        let o = site.run(&[], &[]);
        assert!(!o.status.success(), "{system} {machine}");
        assert!(stderr(&o).contains("x86_64 only"), "{}", stderr(&o));
        assert!(site.urls().is_empty());
    }
}

#[test]
fn adr028_ci_install_sh_names_a_missing_tool_before_any_request() {
    if !supported() {
        return;
    }
    let tools = ["curl", "sha256sum", "tar", "awk", "grep"];
    for missing in tools {
        let site = Site::new("tools");
        let only = site.dir.join("only");
        std::fs::create_dir(&only).unwrap();
        std::os::unix::fs::symlink(site.dir.join("bin/id"), only.join("id")).unwrap();
        for tool in tools
            .iter()
            .chain(&["sh", "uname"])
            .filter(|t| **t != missing)
        {
            let real = Command::new("sh")
                .arg("-c")
                .arg(format!("command -v {tool}"))
                .output()
                .unwrap();
            let real = String::from_utf8(real.stdout).unwrap();
            std::os::unix::fs::symlink(real.trim(), only.join(tool)).unwrap();
        }
        let o = site.run(&[], &[("PATH", only.to_str().unwrap())]);
        assert!(!o.status.success(), "{missing}");
        assert!(
            stderr(&o).contains(&format!("This needs {missing}.")),
            "{missing}: {}",
            stderr(&o)
        );
        assert!(site.urls().is_empty());
    }
}

#[test]
fn adr028_ci_install_sh_says_so_when_there_is_no_release() {
    if !supported() {
        return;
    }
    let mut site = Site::new("empty");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    site.list(&[]);
    let o = site.run(&[], &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("Could not find a published release of crabnebula-dev/eu-fstp"),
        "{}",
        stderr(&o)
    );
    assert_eq!(site.urls().len(), 2);
}

#[test]
fn adr028_ci_install_sh_stops_when_a_download_is_missing_and_cleans_up() {
    if !supported() {
        return;
    }
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    for gone in ["SHA256SUMS", name] {
        let mut site = Site::new("missing");
        site.repository(ID, "crabnebula-dev/eu-fstp");
        site.release("v0.1.0");
        site.github
            .routes
            .lock()
            .unwrap()
            .remove(&Site::path(&format!("{DL}/v0.1.0/{gone}")));
        let o = site.run(&["v0.1.0"], &[]);
        assert!(!o.status.success(), "{gone}");
        assert_eq!(site.admin_calls(), "", "{gone}");
        assert_eq!(site.leftovers(), 0, "{gone}");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_sums_with_a_malformed_digest() {
    if !supported() {
        return;
    }
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    for digest in [
        |hex: &str| hex.to_uppercase(),
        |hex: &str| hex[..63].to_owned(),
        |hex: &str| format!("{hex}0"),
    ] {
        let mut site = Site::new("digest");
        site.repository(ID, "crabnebula-dev/eu-fstp");
        let (bytes, hex) = site.tarball("v0.1.0");
        site.serve(
            &format!("{DL}/v0.1.0/SHA256SUMS"),
            format!("{}  {name}\n", digest(&hex)).as_bytes(),
        );
        site.serve(&format!("{DL}/v0.1.0/{name}"), &bytes);
        let o = site.run(&["v0.1.0"], &[]);
        assert!(!o.status.success());
        assert!(stderr(&o).contains("no line for"), "{}", stderr(&o));
        assert_eq!(site.admin_calls(), "");
    }
}

#[test]
fn adr028_ci_install_sh_refuses_a_tarball_without_fstp_admin() {
    if !supported() {
        return;
    }
    let mut site = Site::new("noadmin");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    let top = site.dir.join("stage/fstp-v0.1.0");
    std::fs::create_dir_all(&top).unwrap();
    std::fs::write(top.join("README"), "no binaries\n").unwrap();
    let out = site.dir.join("stage/empty.tar.gz");
    let ok = Command::new("tar")
        .arg("-C")
        .arg(site.dir.join("stage"))
        .arg("-czf")
        .arg(&out)
        .arg("fstp-v0.1.0")
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let bytes = std::fs::read(&out).unwrap();
    let sum = Command::new("sha256sum").arg(&out).output().unwrap();
    let hex = String::from_utf8(sum.stdout).unwrap()[..64].to_owned();
    let name = "fstp-v0.1.0-x86_64-linux.tar.gz";
    site.serve(
        &format!("{DL}/v0.1.0/SHA256SUMS"),
        format!("{hex}  {name}\n").as_bytes(),
    );
    site.serve(&format!("{DL}/v0.1.0/{name}"), &bytes);
    let o = site.run(&["v0.1.0"], &[]);
    assert!(!o.status.success());
    assert_eq!(site.leftovers(), 0);
}

#[test]
fn adr028_ci_install_sh_exits_as_fstp_admin_does_and_cleans_up() {
    if !supported() {
        return;
    }
    let mut site = Site::new("exit");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    site.release("v0.1.0");
    let o = site.run(&["v0.1.0"], &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(site.leftovers(), 0);
    let o = site.run(&["v0.1.0"], &[("FSTP_TEST_EXIT", "3")]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert_eq!(site.leftovers(), 0);
    assert_eq!(site.admin_calls().lines().count(), 2);
}

#[test]
fn adr028_ci_install_sh_runs_from_a_pipe_and_a_cut_download_runs_nothing() {
    if !supported() {
        return;
    }
    let text = std::fs::read(script()).unwrap();
    let mut site = Site::new("pipe");
    site.repository(ID, "crabnebula-dev/eu-fstp");
    site.release("v0.1.0");
    let o = site.pipe(&text, &["v0.1.0"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(site.admin_calls().lines().count(), 1);
    let asked = site.urls().len();

    // Every cut at a line end, and every byte of the last line.
    let last = text[..text.len() - 1]
        .iter()
        .rposition(|b| *b == b'\n')
        .unwrap();
    let cuts = text
        .iter()
        .enumerate()
        .filter(|(i, b)| **b == b'\n' || *i > last)
        .map(|(i, _)| i);
    for cut in cuts.filter(|c| *c + 1 < text.len()) {
        site.pipe(&text[..cut], &["v0.1.0"]);
        assert_eq!(site.urls().len(), asked, "cut at byte {cut}");
    }
    assert_eq!(site.admin_calls().lines().count(), 1);
    assert_eq!(site.leftovers(), 0);
}

/// ADR-028 "First install": every documented install command saves the
/// installer to a file and runs it only after `curl` succeeds. A pipe
/// into `sh` exits 0 when `curl` fails before sending a byte. This test
/// reads text only, so it runs on every platform.
#[test]
fn adr028_ci_documented_install_commands_run_a_downloaded_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in [
        "install.sh",
        "docs/guide/upgrades.md",
        "docs/adr/ADR-028-operator-tool-and-host-configuration.md",
        ".github/workflows/release.yml",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let commands: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("curl") && l.contains("/install.sh"))
            .collect();
        assert!(!commands.is_empty(), "{file} shows no install command");
        for line in commands {
            assert!(
                !line.contains("| sudo sh") && !line.contains("\\| sudo sh"),
                "{file} pipes the installer into sh: {line}"
            );
            assert!(
                line.contains("-o install.sh ") && line.contains(" && sudo sh install.sh"),
                "{file} does not run a downloaded installer: {line}"
            );
        }
    }
}

/// ADR-028 "Going back": rollback refuses a caller that is not root, so
/// every restore or rollback command the guide gives to copy runs with
/// sudo. A command is the tool's name followed by its arguments.
#[test]
fn adr028_ci_documented_recovery_commands_run_with_sudo() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join("docs/guide/upgrades.md")).unwrap();
    let mut found = 0;
    for command in [
        "fstp-admin restore --to ",
        "fstp-admin rollback v",
        "fstp-admin rollback <",
    ] {
        for (at, _) in text.match_indices(command) {
            found += 1;
            let before = &text[..at];
            assert!(
                before.ends_with("sudo "),
                "runs without sudo: {}",
                text[at..].lines().next().unwrap()
            );
        }
    }
    assert!(found >= 4, "the guide shows {found} recovery commands");
}
