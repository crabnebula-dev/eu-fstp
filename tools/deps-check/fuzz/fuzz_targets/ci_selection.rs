//! Fuzz target for the readers of the CI test selection (TH-26,
//! H-05, ADR-003).
//!
//! Beyond "no panic": the properties in `deps_check::fuzzing::ci_selection`,
//! which returns an error when one fails.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = deps_check::fuzzing::ci_selection(data) {
        panic!("ci_selection: {e}");
    }
});
