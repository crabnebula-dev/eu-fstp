//! ADR-028 "Releases and upgrades", first install: `install.sh` at the top
//! of the repository, run with stand-ins for `curl` and `id` in `PATH`.
//! The stand-in curl serves files by URL and logs every URL asked for.
//! The release's `fstp-admin` is a stand-in that logs its arguments.
//!
//! `install.sh` refuses anything but Linux on x86_64, so these tests do
//! nothing elsewhere.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ID: &str = "1432522352";
const API: &str = "https://api.github.com/repositories/1432522352";
const DL: &str = "https://github.com/crabnebula-dev/eu-fstp/releases/download";

fn supported() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

struct Site {
    dir: PathBuf,
    routes: String,
}

impl Site {
    fn new(tag: &str) -> Site {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fstp-install-sh-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["bin", "srv", "stage"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let site = Site {
            dir,
            routes: String::new(),
        };
        site.tool(
            "curl",
            "out=''; prev=''; url=''\n\
             for a; do [ \"$prev\" = -o ] && out=$a; prev=$a; url=$a; done\n\
             printf '%s\\n' \"$url\" >> \"$0.log\"\n\
             src=$(awk -F'\\t' -v u=\"$url\" '$1 == u { print $2; exit }' \"$0.routes\")\n\
             [ -n \"$src\" ] || exit 22\n\
             if [ \"$out\" = - ]; then cat \"$src\"; else cp \"$src\" \"$out\"; fi\n",
        );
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

    fn serve(&mut self, url: &str, body: &[u8]) {
        let file = self
            .dir
            .join("srv")
            .join(self.routes.lines().count().to_string());
        std::fs::write(&file, body).unwrap();
        writeln!(self.routes, "{url}\t{}", file.display()).unwrap();
        std::fs::write(self.dir.join("bin/curl.routes"), &self.routes).unwrap();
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
    /// arguments, and returns it with its SHA-256.
    fn tarball(&self, tag: &str) -> (Vec<u8>, String) {
        let top = self.dir.join("stage").join(format!("fstp-{tag}"));
        std::fs::create_dir_all(top.join("bin")).unwrap();
        let admin = top.join("bin/fstp-admin");
        std::fs::write(
            &admin,
            format!(
                "#!/bin/sh\necho \"{tag} $*\" >> \"{}\"\n",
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
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh");
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("sh");
        cmd.arg(script)
            .args(args)
            .env("PATH", path)
            .env_remove("FSTP_REPOSITORY_ID")
            .env_remove("FSTP_REPOSITORY");
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn admin_log(&self) -> PathBuf {
        self.dir.join("admin.log")
    }

    fn admin_calls(&self) -> String {
        std::fs::read_to_string(self.admin_log()).unwrap_or_default()
    }

    fn urls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("bin/curl.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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
