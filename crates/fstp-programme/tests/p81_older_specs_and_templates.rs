//! P-81 joined the spec after specs, drafts and template starts were
//! stored (issue #102). Each must keep the meaning it had: an older spec
//! decodes with P-81 as a gap, and version 1 of the SuperSAFE template
//! stays what a stored `StartApplied` named.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::time::Months;
use fstp_programme::{
    Field, FieldId, FieldValue, SUPERSAFE_TEMPLATE, decode_fixture, encode_spec, offered_templates,
    shipped_templates,
};

/// The SuperSAFE fixture as it stood before P-81 (commit ac2276f8).
const BEFORE_P81: &str = include_str!("data/supersafe.before-p81.programme.json");

/// P-81, ADR-034 section 3: the fixture written before P-81 decodes, with
/// P-81 as a gap.
#[test]
fn p81_fixture_written_before_it_decodes_with_a_gap() {
    assert!(!BEFORE_P81.contains("p81_min_open_period"));
    let old = decode_fixture(BEFORE_P81).expect("the older fixture decodes");
    assert_eq!(old.spec.get(FieldId::P81), Field::Unset);
}

/// R-PG-02, P-81: template version 1 equals the template the older
/// fixture gave, so a stored start replays with the same fields.
#[test]
fn r_pg_02_p81_template_version_1_is_unchanged() {
    let old = decode_fixture(BEFORE_P81).expect("the older fixture decodes");
    let mut want = old.spec;
    for f in old.synthetic.keys() {
        want.unset(*f);
    }
    let shipped = shipped_templates().unwrap();
    let v1 = shipped
        .iter()
        .find(|t| t.id == SUPERSAFE_TEMPLATE && t.version.get() == 1)
        .expect("version 1 still ships");
    assert_eq!(encode_spec(&v1.spec), encode_spec(&want));
}

/// R-PG-02, P-81: a new start is offered version 2 alone, which sets two
/// months.
#[test]
fn r_pg_02_p81_new_starts_are_offered_version_2() {
    let offered = offered_templates().unwrap();
    let [t] = offered.as_slice() else {
        panic!("expected one offered template");
    };
    assert_eq!((t.id, t.version.get()), (SUPERSAFE_TEMPLATE, 2));
    assert_eq!(
        t.spec.get(FieldId::P81),
        Field::Set(FieldValue::P81(Months::new(2)))
    );
}
