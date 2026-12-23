//! P-81 NOTE 11 in the creator: no save and no start stores a minimum open
//! period below the one of the funder profile (David, 2026-12-17).

use fstp_creator::{CheckDetail, CheckId, CreatorCommand, CreatorRefusal, StartingPoint};
use fstp_domain::Command;
use fstp_domain::id::{BindingId, ContentDigest, PolicyVersionId, ProgrammeId, TextId, TextRef};
use fstp_domain::policy::{OpaqueValue, ParamId, PolicyVersion};
use fstp_domain::record::Record;
use fstp_domain::refusal::RuleRef;
use fstp_domain::roles::Role;
use fstp_domain::time::Months;
use fstp_programme::OpenPeriodRefusal::{BelowProfile, Unreadable};
use fstp_programme::{FieldId, FieldValue};

use crate::harness::{
    Cell, Fail, M1, P, Rec, TA, blank_policy, edit, expected_open_entry, forged, synthetic_spec,
    value_of,
};

/// The programme that clones P.
const Q: ProgrammeId = ProgrammeId::from_raw(8);

/// P-81 as `v` stores it.
fn p81(v: &PolicyVersion) -> Option<&str> {
    v.live.opaque.get(&ParamId::P81).map(OpaqueValue::as_str)
}

/// A cell whose draft P holds P-81 as `json`, or no P-81 for `None`. Only
/// a forged entry can hold less than the profile's minimum.
fn stored(json: Option<&str>) -> Cell {
    let mut c = Cell::genesis();
    let ctx = c.ctx(TA);
    let mut entry = expected_open_entry(&ctx);
    for r in &mut entry {
        if let Rec::Core(Record::PolicyVersionRecorded { version, .. }) = r {
            let _ = version.live.opaque.remove(&ParamId::P81);
            if let Some(j) = json {
                let v = OpaqueValue::from_value(&fstp_json::parse_str(j).unwrap()).unwrap();
                let _ = version.live.opaque.insert(ParamId::P81, v);
            }
        }
    }
    c.append(&entry, ctx.now);
    c.grant(M1, Role::ProgrammeManager, 1);
    c
}

/// P-81: a save of 0 or 1 month is refused by name and appends nothing. A
/// save of 2 or 3 reaches the policy.
#[test]
fn p81_save_below_the_profile_minimum_is_refused() {
    let mut cell = forged();
    for months in [0, 1] {
        let before = (cell.entries.len(), cell.policy().clone());
        let got = cell.save(M1, vec![edit(FieldValue::P81(Months::new(months)), 1)]);
        let want = Err(Fail::Creator(CreatorRefusal::OpenPeriod(BelowProfile)));
        assert_eq!(got, want, "{months} months");
        assert_eq!((cell.entries.len(), cell.policy().clone()), before);
    }
    for (months, want) in [(2, r#"{"months":2}"#), (3, r#"{"months":3}"#)] {
        cell.save(M1, vec![edit(FieldValue::P81(Months::new(months)), 2)])
            .unwrap_or_else(|f| panic!("{months} months: {f:?}"));
        assert_eq!(p81(cell.policy()), Some(want));
    }
}

/// Opens Q for M1 and starts it as a clone of P, whose stored P-81 is
/// `source`. Q saved a policy field before when `saved`. Gives the P-81 of
/// Q's head.
fn cloned(source: Option<&str>, saved: bool) -> Result<Option<String>, Fail> {
    let mut cell = stored(source);
    let open = CreatorCommand::OpenDraft {
        programme: Q,
        version: PolicyVersionId::from_raw(80),
        profile: blank_policy().frozen.p53,
        name: None,
    };
    cell.run(&open, TA).unwrap_or_else(|f| panic!("{f:?}"));
    cell.run_core(TA, |ctx| Command::GrantRole {
        binding: BindingId::from_raw(2),
        account: M1,
        programme: Q,
        role: Role::ProgrammeManager,
        start: ctx.now,
        second_admin: None,
        confidentiality: Some(TextRef::new(
            TextId::from_raw(50_002),
            ContentDigest::from_bytes([4; 32]),
        )),
        organisation: None,
        end: None,
    })
    .unwrap_or_else(|f| panic!("{f:?}"));
    if saved {
        let save = CreatorCommand::SaveFields {
            programme: Q,
            base: cell.creator.head(Q).unwrap(),
            fields: vec![edit(value_of(&synthetic_spec(), FieldId::P09), 1)],
            clear: Vec::new(),
        };
        cell.run(&save, M1).unwrap_or_else(|f| panic!("{f:?}"));
    }
    let clone = CreatorCommand::ApplyStart {
        programme: Q,
        base: cell.creator.head(Q).unwrap(),
        start: StartingPoint::Clone { source: P },
    };
    let entries = cell.entries.len();
    if let Err(f) = cell.run(&clone, M1) {
        assert_eq!(cell.entries.len(), entries, "a refusal appends nothing");
        return Err(f);
    }
    let head = fstp_domain::policy::head(&cell.core, Q).unwrap();
    Ok(p81(head).map(str::to_owned))
}

/// P-81: a clone copies a minimum the profile allows. It is refused when
/// the source stores a lower one or none, whatever the new draft saved.
#[test]
fn p81_clone_never_stores_less_than_the_profile_minimum() {
    for saved in [false, true] {
        for json in [r#"{"months":2}"#, r#"{"months":3}"#] {
            assert_eq!(cloned(Some(json), saved), Ok(Some(json.to_owned())));
        }
        for (json, why) in [
            (None, Unreadable),
            (Some(r#"{"months":0}"#), BelowProfile),
            (Some(r#"{"months":1}"#), BelowProfile),
        ] {
            let want = Err(Fail::Creator(CreatorRefusal::OpenPeriod(why)));
            assert_eq!(cloned(json, saved), want, "{json:?} {saved}");
        }
    }
}

/// P-81, I-66: a stored draft with a minimum below the profile's, or
/// without one, fails the report, so it cannot be activated.
#[test]
fn p81_i66_a_draft_without_the_minimum_fails_the_report() {
    let fails = |json: Option<&str>| {
        stored(json).report(None).failures().any(|r| {
            r.check == CheckId::PolicyInvalid
                && r.detail == CheckDetail::Rule(RuleRef::Param(ParamId::P81))
        })
    };
    assert!(fails(None));
    assert!(fails(Some(r#"{"months":0}"#)));
    assert!(fails(Some(r#"{"months":1}"#)));
    assert!(!fails(Some(r#"{"months":2}"#)));
    assert!(!fails(Some(r#"{"months":3}"#)));
}
