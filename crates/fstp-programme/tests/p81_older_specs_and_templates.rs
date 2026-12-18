//! P-81 joined the spec after specs were stored (issue #102). An older
//! spec decodes with P-81 as a gap, and the shipped template sets it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::time::Months;
use fstp_programme::{
    Field, FieldId, FieldValue, SUPERSAFE_TEMPLATE, decode_fixture, shipped_templates,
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

/// R-PG-02, P-81: one template is offered, version 3 since P-80, and it
/// sets two months.
#[test]
fn r_pg_02_p81_version_3_is_the_only_template() {
    let shipped = shipped_templates().unwrap();
    let [t] = shipped.as_slice() else {
        panic!("expected one template");
    };
    assert_eq!((t.id, t.version.get()), (SUPERSAFE_TEMPLATE, 3));
    assert_eq!(
        t.spec.get(FieldId::P81),
        Field::Set(FieldValue::P81(Months::new(2)))
    );
}
