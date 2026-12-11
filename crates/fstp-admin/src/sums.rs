//! The SHA-256 an admin gives for a downloaded release tarball, either
//! written out (`--sha256 <hex>`) or as the line of the release's
//! `SHA256SUMS` that names the tarball (`--sums <file>`).

use std::io::Read as _;
use std::path::Path;

use crate::fail::USAGE;
use crate::say::{Part, err};
use crate::upgrade::Digest;

/// The largest `SHA256SUMS` file read.
pub const MAX_BYTES: u64 = 1 << 20;

/// Where the tarball's SHA-256 comes from.
#[derive(Clone, Copy, Debug)]
pub enum Check<'a> {
    /// `--sha256 <hex>`.
    Sha256(&'a str),
    /// `--sums <file>`.
    Sums(&'a str),
}

impl<'a> Check<'a> {
    /// The check that `option` names, or `None`.
    #[must_use]
    pub fn of(option: &str, value: &'a str) -> Option<Check<'a>> {
        match option {
            "--sha256" => Some(Check::Sha256(value)),
            "--sums" => Some(Check::Sums(value)),
            _ => None,
        }
    }
}

/// The SHA-256 that `check` gives for `tarball`.
///
/// # Errors
///
/// [`USAGE`], after telling the admin what is wrong.
pub fn digest(tarball: &Path, check: Check<'_>) -> Result<Digest, u8> {
    let refuse = |parts: &[Part<'_>]| {
        err(parts);
        USAGE
    };
    match check {
        Check::Sha256(hex) => Digest::parse(hex)
            .ok_or_else(|| refuse(&[Part::T("The SHA-256 must be 64 lowercase hex digits.")])),
        Check::Sums(file) => {
            let Some(name) = tarball.file_name().and_then(|n| n.to_str()) else {
                return Err(refuse(&[Part::T(
                    "Name the tarball file, such as fstp-v0.3.0-x86_64-linux.tar.gz.",
                )]));
            };
            let Some(text) = read(Path::new(file)) else {
                return Err(refuse(&[
                    Part::T("Could not read "),
                    Part::Name(file),
                    Part::T(" as a SHA256SUMS file of at most 1 MiB. Nothing was changed."),
                ]));
            };
            parse(&text, name).ok_or_else(|| {
                refuse(&[
                    Part::Name(file),
                    Part::T(" does not name "),
                    Part::Name(name),
                    Part::T(" exactly once. Keep the published file name. Nothing was changed."),
                ])
            })
        }
    }
}

fn read(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// The SHA-256 that a `SHA256SUMS` text gives for the file `name`.
///
/// A line is 64 lowercase hex digits, then two spaces or ` *`, then the
/// file name. Lines for other files are skipped. `None` when no line or
/// more than one names `name`, or its digest is malformed. Fuzzed as
/// `sums_decode`.
#[must_use]
pub fn parse(text: &str, name: &str) -> Option<Digest> {
    let mut found = None;
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((hex, rest)) = line.split_once(' ') else {
            continue;
        };
        let file = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .unwrap_or(rest);
        if file != name {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(Digest::parse(hex)?);
    }
    found
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use std::path::PathBuf;

    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NAME: &str = "fstp-v0.1.0-x86_64-linux.tar.gz";

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("fstp-sums-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }

        fn file(&self, name: &str, bytes: impl AsRef<[u8]>) -> String {
            let p = self.0.join(name);
            std::fs::write(&p, bytes).unwrap();
            p.to_str().unwrap().to_owned()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn hex(d: Result<Digest, u8>) -> Result<String, u8> {
        d.map(|d| d.hex())
    }

    #[test]
    fn parse_takes_the_line_of_the_name_in_text_or_binary_mode() {
        let text = format!("{}  fstp-v0.1.0.cdx.json\n{HEX}  {NAME}\n", "f".repeat(64));
        assert_eq!(parse(&text, NAME).map(|d| d.hex()), Some(HEX.into()));
        let binary = format!("{HEX} *{NAME}\r\n");
        assert_eq!(parse(&binary, NAME).map(|d| d.hex()), Some(HEX.into()));
    }

    #[test]
    fn parse_refuses_a_missing_duplicate_or_malformed_line() {
        assert_eq!(parse(&format!("{HEX}  other.tar.gz\n"), NAME), None);
        assert_eq!(parse("", NAME), None);
        assert_eq!(
            parse(&format!("{HEX}  {NAME}\n{HEX}  {NAME}\n"), NAME),
            None
        );
        assert_eq!(
            parse(&format!("{}  {NAME}\n", HEX.to_uppercase()), NAME),
            None
        );
        assert_eq!(parse(&format!("{}  {NAME}\n", &HEX[..60]), NAME), None);
        assert_eq!(parse(&format!("{HEX}  x/{NAME}\n"), NAME), None);
    }

    /// ADR-028 "Releases and upgrades", row "Download".
    #[test]
    fn adr028_ci_sums_gives_the_digest_of_the_tarball_file_name() {
        let d = Dir::new("ok");
        let text = format!("{}  fstp-v0.1.0.cdx.json\n{HEX}  {NAME}\n", "f".repeat(64));
        let sums = d.file("SHA256SUMS", text);
        let tarball = d.0.join("elsewhere").join(NAME);
        assert_eq!(hex(digest(&tarball, Check::Sums(&sums))), Ok(HEX.into()));
    }

    #[test]
    fn adr028_ci_sums_refuses_a_renamed_tarball() {
        let d = Dir::new("renamed");
        let sums = d.file("SHA256SUMS", format!("{HEX}  {NAME}\n"));
        let renamed = Path::new("fstp.tar.gz");
        assert_eq!(hex(digest(renamed, Check::Sums(&sums))), Err(USAGE));
    }

    #[test]
    fn adr028_ci_sums_refuses_a_missing_oversized_or_binary_file() {
        let d = Dir::new("bad");
        let tarball = Path::new(NAME);
        let missing = d.0.join("missing").to_str().unwrap().to_owned();
        let mut big = format!("{HEX}  {NAME}\n");
        big.push_str(&"#".repeat(usize::try_from(MAX_BYTES).unwrap()));
        let big = d.file("big", big);
        let binary = d.file("binary", [0xff, 0xfe, b'\n']);
        for file in [missing, big, binary] {
            assert_eq!(
                hex(digest(tarball, Check::Sums(&file))),
                Err(USAGE),
                "{file}"
            );
        }
    }

    #[test]
    fn adr028_ci_sha256_takes_lowercase_hex_only() {
        let tarball = Path::new(NAME);
        assert_eq!(hex(digest(tarball, Check::Sha256(HEX))), Ok(HEX.into()));
        assert_eq!(hex(digest(tarball, Check::Sha256("abc"))), Err(USAGE));
        let upper = HEX.to_uppercase();
        assert_eq!(hex(digest(tarball, Check::Sha256(&upper))), Err(USAGE));
    }

    #[test]
    fn check_knows_only_its_two_options() {
        assert!(matches!(Check::of("--sha256", HEX), Some(Check::Sha256(_))));
        assert!(matches!(Check::of("--sums", "f"), Some(Check::Sums(_))));
        assert!(Check::of("--sha", HEX).is_none());
    }
}
