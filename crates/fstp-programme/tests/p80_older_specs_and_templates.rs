//! P-80, R-PG-01, R-PG-02: specs and templates written before P-80 existed.
//!
//! `data/supersafe_before_p80.programme.json` is the SuperSAFE fixture as
//! the platform shipped it with P-81 and before P-80 (decided 2026-12-16),
//! at commit 35b8c243. Version 2 of the SuperSAFE template was built from it. A shipped template version
//! never changes, since a ledger may hold a start from it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroU16;

use fstp_programme::{
    Field, FieldId, FieldValue, SUPERSAFE_TEMPLATE, Template, decode_fixture, decode_spec,
    encode_spec, shipped_template_versions, shipped_templates, supersafe_fixture,
};

const BEFORE_P80: &str = include_str!("data/supersafe_before_p80.programme.json");

/// SuperSAFE at `version`.
fn supersafe(version: u32) -> Template {
    shipped_template_versions()
        .expect("templates")
        .into_iter()
        .find(|t| t.id == SUPERSAFE_TEMPLATE && t.version.get() == version)
        .unwrap_or_else(|| panic!("no SuperSAFE template version {version}"))
}

/// R-PG-01, P-80: a spec written before P-80 decodes with its default, 1.
/// Every other value is the one the text holds.
#[test]
fn p80_older_spec_decodes_with_the_default() {
    assert!(!BEFORE_P80.contains("p80_"), "the text predates P-80");
    let older = decode_fixture(BEFORE_P80).expect("the older fixture decodes");
    assert_eq!(
        older.spec.get(FieldId::P80),
        Field::Set(FieldValue::P80(NonZeroU16::MIN))
    );
    let now = supersafe_fixture().expect("the fixture");
    assert_eq!(older, now, "P-80 at its default is the only difference");
    let again = decode_spec(encode_spec(&older.spec).as_bytes()).expect("round trip");
    assert_eq!(again, older.spec);
}

/// R-PG-01, P-80: an explicit `null` stays a gap, and a value stays itself.
#[test]
fn p80_stated_member_is_never_replaced_by_the_default() {
    let mut spec = supersafe_fixture().expect("fixture").spec;
    spec.unset(FieldId::P80);
    let gap = decode_spec(encode_spec(&spec).as_bytes()).expect("a gap decodes");
    assert_eq!(gap.get(FieldId::P80), Field::Unset);
    let two = FieldValue::P80(NonZeroU16::new(2).unwrap());
    spec.set(two.clone());
    let back = decode_spec(encode_spec(&spec).as_bytes()).expect("a value decodes");
    assert_eq!(back.get(FieldId::P80), Field::Set(two));
}

/// R-PG-02, P-80: version 2 of the SuperSAFE template is the older
/// fixture without its synthetic fields, and it sets no P-80.
#[test]
fn r_pg_02_p80_template_version_2_stays_as_it_was() {
    let older = decode_fixture(BEFORE_P80).expect("the older fixture decodes");
    let mut want = older.spec;
    for f in older.synthetic.keys() {
        want.unset(*f);
    }
    want.unset(FieldId::P80);
    assert_eq!(supersafe(2).spec, want);
}

/// R-PG-02, P-80: version 3 adds P-80 and nothing else, and the catalogue
/// offers the current version only.
#[test]
fn r_pg_02_p80_comes_with_template_version_3() {
    let mut v3 = supersafe(3).spec;
    assert_eq!(
        v3.get(FieldId::P80),
        Field::Set(FieldValue::P80(NonZeroU16::MIN))
    );
    v3.unset(FieldId::P80);
    assert_eq!(v3, supersafe(2).spec);
    let offered: Vec<(u128, u32)> = shipped_templates()
        .expect("templates")
        .iter()
        .map(|t| (t.id.raw(), t.version.get()))
        .collect();
    assert_eq!(offered, [(SUPERSAFE_TEMPLATE.raw(), 3)]);
}
