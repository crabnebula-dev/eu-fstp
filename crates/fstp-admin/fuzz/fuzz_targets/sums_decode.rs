//! Fuzz target `sums_decode`: `fstp_admin::sums::parse` on any text.
//! It must not panic, must be deterministic, and a digest it returns
//! must appear on a line that names the file.

#![no_main]

use libfuzzer_sys::fuzz_target;

const NAME: &str = "fstp-v0.1.0-x86_64-linux.tar.gz";

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let first = fstp_admin::sums::parse(&text, NAME);
    assert_eq!(
        first,
        fstp_admin::sums::parse(&text, NAME),
        "not deterministic"
    );
    if let Some(d) = first {
        let hex = d.hex();
        assert!(
            text.lines().any(|l| {
                let l = l.strip_suffix('\r').unwrap_or(l);
                l.starts_with(&hex) && l.ends_with(NAME)
            }),
            "a digest not on a line naming the file"
        );
    }
});
