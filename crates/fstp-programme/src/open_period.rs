//! The minimum open period a funder profile sets (P-81 NOTE 11).
//!
//! Under the Horizon Europe profile the value is a hard limit: a programme
//! may set a longer minimum, never a shorter one (David, 2026-12-17). The
//! limit belongs to the profile, so the domain core, which holds P-53 as
//! an opaque value, does not know it. Every path that stores a policy
//! version asks [`check_open_period`]: the creator's saves and starts, and
//! the engine for each core command.

use fstp_domain::policy::{ParamId, PolicyVersion};

use crate::profile::FunderProfile;
use crate::spec::{FieldId, FieldValue, decode_field_value};

/// Why a policy version may not be stored under its funder profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpenPeriodRefusal {
    /// P-81 is below the profile's minimum.
    BelowProfile,
    /// P-81 is missing or does not read.
    Unreadable,
}

/// Checks P-81 of `version` against the funder profile its P-53 names. A
/// profile that sets no minimum limits nothing here; the domain core
/// refuses a missing value under every profile.
pub fn check_open_period(version: &PolicyVersion) -> Result<(), OpenPeriodRefusal> {
    let Some(profile) = FunderProfile::governing(&version.frozen.p53) else {
        return Ok(());
    };
    let stored = version.live.opaque.get(&ParamId::P81);
    match stored.map(|v| decode_field_value(FieldId::P81, v.as_str().as_bytes())) {
        Some(Ok(FieldValue::P81(m))) if m >= profile.min_open_period() => Ok(()),
        Some(Ok(FieldValue::P81(_))) => Err(OpenPeriodRefusal::BelowProfile),
        _ => Err(OpenPeriodRefusal::Unreadable),
    }
}
