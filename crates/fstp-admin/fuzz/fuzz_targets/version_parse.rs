//! ADR-028 release names must round-trip and order a prerelease below its release.

#![no_main]

use fstp_admin::upgrade::Version;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Some(version) = Version::parse(&text) {
        assert_eq!(version.as_str(), text);
        assert!(text.len() <= 64);
        assert!(!text.contains('/'));
        assert_eq!(Version::parse(version.as_str()), Some(version));
    }

    let suffix: String = data
        .iter()
        .take(58)
        .map(|b| char::from(b'a' + b % 26))
        .collect();
    let name = format!("v1.0.0-{suffix}");
    let parsed = Version::parse(&name);
    assert_eq!(parsed.is_some(), !suffix.is_empty() && name.len() <= 64);
    if let Some(prerelease) = parsed {
        let release = Version::parse("v1.0.0").expect("valid release");
        assert!(prerelease < release);
        assert!(Version::parse(&format!("{name}/x")).is_none());
    }
});
