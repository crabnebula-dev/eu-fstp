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

/// A cell whose draft P was opened with P-81 as `json`, or before P-81
/// existed for `None`. Only a stored entry can hold such a policy.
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
/// save of 2 or 3 reaches the policy. The same holds on a draft opened
/// before P-81.
#[test]
fn p81_save_below_the_profile_minimum_is_refused() {
    for mut cell in [forged(), stored(None)] {
        for months in [0, 1] {
            let before = (cell.entries.len(), cell.policy().clone());
            let got = cell.save(M1, vec![edit(FieldValue::P81(Months::new(months)), 1)]);
            assert_eq!(
                got,
                Err(Fail::Creator(CreatorRefusal::OpenPeriodBelowProfile)),
                "{months} months"
            );
            assert_eq!((cell.entries.len(), cell.policy().clone()), before);
        }
        for (months, want) in [(2, r#"{"months":2}"#), (3, r#"{"months":3}"#)] {
            cell.save(M1, vec![edit(FieldValue::P81(Months::new(months)), 2)])
                .unwrap_or_else(|f| panic!("{months} months: {f:?}"));
            assert_eq!(p81(cell.policy()), Some(want));
        }
    }
}

/// P-81, I-51: a save of another field compiles an older draft again, so
/// its gap takes the profile's minimum. The draft still shows the gap.
#[test]
fn p81_another_save_gives_an_older_draft_the_profile_minimum() {
    let mut cell = stored(None);
    let p09 = value_of(&synthetic_spec(), FieldId::P09);
    cell.save(M1, vec![edit(p09, 1)])
        .unwrap_or_else(|f| panic!("{f:?}"));
    assert_eq!(p81(cell.policy()), Some(r#"{"months":2}"#));
    let set = cell.creator.draft(P).unwrap().set_fields();
    assert!(!set.contains(&FieldId::P81));
}

/// Opens Q for M1 and starts it as a clone of P, whose stored P-81 is
/// `source`. Gives the P-81 of Q's head.
fn cloned(source: Option<&str>) -> Result<Option<String>, Fail> {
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
    let clone = CreatorCommand::ApplyStart {
        programme: Q,
        base: cell.creator.head(Q).unwrap(),
        start: StartingPoint::Clone { source: P },
    };
    cell.run(&clone, M1)?;
    let head = fstp_domain::policy::head(&cell.core, Q).unwrap();
    Ok(p81(head).map(str::to_owned))
}

/// P-81: a clone copies a minimum the profile allows. It is refused when
/// the source stores a lower one, or none: the copy is a new policy, so it
/// is not exempt.
#[test]
fn p81_clone_never_stores_less_than_the_profile_minimum() {
    let (two, three) = (r#"{"months":2}"#, r#"{"months":3}"#);
    for json in [two, three] {
        assert_eq!(cloned(Some(json)), Ok(Some(json.to_owned())));
    }
    for json in [None, Some(r#"{"months":0}"#), Some(r#"{"months":1}"#)] {
        let below = Err(Fail::Creator(CreatorRefusal::OpenPeriodBelowProfile));
        assert_eq!(cloned(json), below, "{json:?}");
    }
}

/// P-81, I-66: a stored draft below the profile minimum fails the report,
/// so it cannot be activated.
#[test]
fn p81_i66_a_draft_below_the_minimum_fails_the_report() {
    let fails = |json: &str| {
        stored(Some(json)).report(None).failures().any(|r| {
            r.check == CheckId::PolicyInvalid
                && r.detail == CheckDetail::Rule(RuleRef::Param(ParamId::P81))
        })
    };
    assert!(fails(r#"{"months":0}"#));
    assert!(fails(r#"{"months":1}"#));
    assert!(!fails(r#"{"months":2}"#));
    assert!(!fails(r#"{"months":3}"#));
}
