//! P-81 NOTE 11: under the Horizon Europe profile two months is a hard
//! limit (David, 2026-12-17). A programme may set a longer minimum open
//! period, never a shorter one. The limit belongs to the profile.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::id::{PolicyVersionId, ProgrammeId};
use fstp_domain::policy::{FunderProfileRef, OpaqueValue, ParamId, PolicyVersion};
use fstp_domain::time::Months;
use fstp_programme::{
    CompileError, CompileIds, FieldValue, FunderProfile, OpenPeriodRefusal, check_open_period,
    compile, supersafe_fixture,
};

/// The SuperSAFE spec with P-81 at `months`, compiled under Horizon Europe.
fn compiled(months: u8) -> Result<PolicyVersion, CompileError> {
    let mut spec = supersafe_fixture().unwrap().spec;
    spec.set(FieldValue::P81(Months::new(months)));
    let ids = CompileIds::new(ProgrammeId::from_raw(1), PolicyVersionId::from_raw(2), None);
    compile(&spec, &FunderProfile::horizon_europe(), ids).map(|c| c.policy)
}

/// The canonical opaque value of `json`.
fn opaque(json: &str) -> OpaqueValue {
    OpaqueValue::from_value(&fstp_json::parse_str(json).unwrap()).unwrap()
}

/// A Horizon Europe policy with P-81 as `json`, or without it.
fn stored(json: Option<&str>) -> PolicyVersion {
    let mut v = compiled(2).unwrap();
    match json {
        Some(j) => drop(v.live.opaque.insert(ParamId::P81, opaque(j))),
        None => drop(v.live.opaque.remove(&ParamId::P81)),
    }
    v
}

/// P-81: a spec below the profile's two months does not compile; two and
/// three do.
#[test]
fn p81_spec_below_the_profile_minimum_does_not_compile() {
    for months in [0, 1] {
        assert_eq!(compiled(months), Err(CompileError::OpenPeriodBelowProfile));
    }
    for months in [2, 3] {
        assert!(compiled(months).is_ok(), "{months} months");
    }
}

/// P-81: a policy version is held to the minimum of the profile its P-53
/// names, at either version of Horizon Europe and in a tenant's own copy.
#[test]
fn p81_policy_version_is_held_to_its_profile() {
    let v1 = FunderProfile::horizon_europe_v1().policy_ref().unwrap();
    let v2 = FunderProfile::horizon_europe().policy_ref().unwrap();
    let tenant = FunderProfileRef(opaque(r#"{"profile":"tenant-he","version":1}"#));
    for profile in [v1, v2, tenant] {
        for (json, want) in [
            (r#"{"months":0}"#, Err(OpenPeriodRefusal::BelowProfile)),
            (r#"{"months":1}"#, Err(OpenPeriodRefusal::BelowProfile)),
            (r#"{"months":2}"#, Ok(())),
            (r#"{"months":3}"#, Ok(())),
            (r#"{"days":90}"#, Err(OpenPeriodRefusal::Unreadable)),
        ] {
            let mut v = stored(Some(json));
            v.frozen.p53 = profile.clone();
            assert_eq!(check_open_period(&v, None), want, "{profile:?} {json}");
        }
    }
}

/// P-81: a policy stored without the value stays exempt (David,
/// 2026-12-16). A new policy cannot omit it, and no edit can drop it.
#[test]
fn p81_only_an_older_stored_policy_goes_without() {
    let (with, without) = (stored(Some(r#"{"months":2}"#)), stored(None));
    assert_eq!(check_open_period(&without, Some(&without)), Ok(()));
    assert_eq!(check_open_period(&with, Some(&without)), Ok(()));
    let below = Err(OpenPeriodRefusal::BelowProfile);
    assert_eq!(check_open_period(&without, None), below);
    assert_eq!(check_open_period(&without, Some(&with)), below);
    // A programme of another profile does not carry its gap into this one.
    let mut other = without.clone();
    other.frozen.p53 = FunderProfileRef(opaque(r#""synthetic funder profile""#));
    assert_eq!(check_open_period(&without, Some(&other)), below);
}

/// P-81: another profile is not limited by the Horizon Europe value.
#[test]
fn p81_another_profile_is_not_limited() {
    for json in [None, Some(r#"{"months":0}"#), Some(r#"{"months":1}"#)] {
        let mut v = stored(json);
        v.frozen.p53 = FunderProfileRef(opaque(r#""synthetic funder profile""#));
        assert_eq!(check_open_period(&v, None), Ok(()), "{json:?}");
    }
}
