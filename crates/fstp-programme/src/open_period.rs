//! The minimum open period a funder profile sets (P-81 NOTE 11).
//!
//! Under the Horizon Europe profile the value is a hard limit: a programme
//! may set a longer minimum, never a shorter one (David, 2026-12-17). The
//! limit belongs to the profile, so the domain core, which holds P-53 as
//! an opaque value, does not know it. Every path that stores a policy
//! version asks [`check_open_period`]: the creator's saves and starts, and
//! the engine for each core command.

use fstp_domain::policy::{OpaqueValue, ParamId, PolicyVersion};

use crate::profile::FunderProfile;
use crate::spec::{FieldId, FieldValue, decode_field_value};

/// Why a policy version may not be stored under its funder profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpenPeriodRefusal {
    /// P-81 is below the profile's minimum, or missing where the profile
    /// sets one.
    BelowProfile,
    /// P-81 does not read.
    Unreadable,
}

/// Checks P-81 of `version` against the funder profile its P-53 names.
/// `base` is the version it replaces, if any.
///
/// A version without P-81 passes only when `base` has none under the same
/// limit: a policy stored before P-81 stays exempt (David, 2026-12-16), and
/// no edit can drop the value or bring an exempt policy under the profile.
pub fn check_open_period(
    version: &PolicyVersion,
    base: Option<&PolicyVersion>,
) -> Result<(), OpenPeriodRefusal> {
    let Some(profile) = FunderProfile::governing(&version.frozen.p53) else {
        return Ok(());
    };
    let Some(stored) = version.live.opaque.get(&ParamId::P81) else {
        let exempt = base.is_some_and(|b| {
            !b.live.opaque.contains_key(&ParamId::P81)
                && FunderProfile::governing(&b.frozen.p53) == Some(profile)
        });
        return if exempt {
            Ok(())
        } else {
            Err(OpenPeriodRefusal::BelowProfile)
        };
    };
    match decode_field_value(FieldId::P81, OpaqueValue::as_str(stored).as_bytes()) {
        Ok(FieldValue::P81(m)) if m >= profile.min_open_period() => Ok(()),
        Ok(FieldValue::P81(_)) => Err(OpenPeriodRefusal::BelowProfile),
        _ => Err(OpenPeriodRefusal::Unreadable),
    }
}
