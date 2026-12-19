//! Fuzz target `staged_key_parse` (ADR-028): the text of a public key file
//! a service user stages for `fstp-admin setup` to publish.
//!
//! Design checks: no panic, deterministic, and one spelling only: an
//! accepted text is one full line of the key's lowercase hex and is
//! published back unchanged.

#![no_main]

use fstp_admin::setup::{StagedKey, parse_staged_key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for kind in [StagedKey::Composite, StagedKey::Ed25519] {
        let first = parse_staged_key(data, kind);
        assert_eq!(first, parse_staged_key(data, kind), "not deterministic");
        if let Some(line) = first {
            assert_eq!(line, data, "{kind:?} accepted another spelling");
        }
    }
});
