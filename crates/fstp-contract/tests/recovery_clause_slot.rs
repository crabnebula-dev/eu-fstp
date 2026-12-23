//! R-CT-01, `contracts.md` Recovery after a false declaration: every
//! generated agreement carries the recovery clause slot, the way I-49
//! requires the flow-down clauses, and rendering refuses terms without it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code asserts on known-good values"
)]

use std::collections::BTreeMap;

use fstp_contract::render::render_with_digest;
use fstp_contract::{
    AgreementValues, ClauseSlot, ContractTerms, RenderError, TermsBlock, agreement_blocks, render,
};
use fstp_domain::ContractTemplate;
use fstp_pdf::{BlockKind, Letterhead};

/// The text of the recovery clause until legal review.
const RECOVERY_PENDING: &str =
    "Recovery of the grant after a false declaration: clause text pending legal review.";

fn terms(blocks: Vec<TermsBlock>) -> ContractTerms {
    ContractTerms {
        template: ContractTemplate::Annexe6MouV1,
        title: "Sub-grant agreement for proposal 7, version 1".to_owned(),
        blocks,
        parties: vec![
            ("lead".to_owned(), "Lead applicant".to_owned()),
            ("signatory".to_owned(), "Contract signatory".to_owned()),
        ],
        letterhead: Letterhead::default(),
    }
}

fn agreement() -> Vec<TermsBlock> {
    agreement_blocks(
        ContractTemplate::Annexe6MouV1,
        &AgreementValues {
            proposal: "7",
            currency: "EUR",
            amount: "50000.00",
            plan: "3",
        },
    )
    .unwrap()
}

/// The generated agreement holds the slot, and the document the PDF is
/// written from shows its pending text as a clause paragraph.
#[test]
fn r_ct_01_rendered_agreement_contains_the_recovery_slot() {
    let t = terms(agreement());
    assert!(t.blocks.contains(&TermsBlock::Slot(
        ClauseSlot::Recovery,
        RECOVERY_PENDING.to_owned()
    )));
    assert_eq!(t.missing_slots(), Vec::<ClauseSlot>::new());
    let doc = t.document();
    let slot: Vec<_> = doc
        .blocks
        .iter()
        .filter(|b| b.text == RECOVERY_PENDING)
        .collect();
    assert_eq!(slot.len(), 1);
    assert_eq!(slot.first().map(|b| b.kind), Some(BlockKind::Paragraph));
    let shown = pdf_text(&render(&t).unwrap());
    assert!(shown.contains(&squeezed(RECOVERY_PENDING)), "{shown}");
    // The reading is of this PDF: a text the terms lack is not found.
    assert!(!shown.contains(&squeezed("SYNTHETIC ABSENT CLAUSE")));
}

/// `s` without white space, since a line break replaces a space.
fn squeezed(s: &str) -> String {
    s.split_whitespace().collect()
}

/// The text a reader sees in `pdf`, without white space: the glyphs of
/// each `Tj`, mapped through the `ToUnicode` table of the one font.
/// `fstp-pdf` writes its streams without a filter.
fn pdf_text(pdf: &[u8]) -> String {
    let raw = String::from_utf8_lossy(pdf);
    // Four hex digits per glyph and per UTF-16 unit.
    let codes = |s: &str| -> Vec<u16> {
        s.as_bytes()
            .chunks(4)
            .map(|c| u16::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    };
    let mut table = BTreeMap::new();
    let maps = raw.split("beginbfchar\n").skip(1);
    for line in maps.flat_map(|m| m.split("endbfchar").next().unwrap().lines()) {
        let (glyph, chars) = line.split_once("> <").unwrap();
        let glyph = codes(glyph.trim_start_matches('<'));
        let chars = codes(chars.trim_end_matches('>'));
        table.insert(*glyph.first().unwrap(), String::from_utf16(&chars).unwrap());
    }
    let mut out = String::new();
    for (_, glyphs) in raw.split("> Tj").filter_map(|s| s.rsplit_once('<')) {
        if !glyphs.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        for glyph in codes(glyphs) {
            out.push_str(table.get(&glyph).unwrap());
        }
    }
    squeezed(&out)
}

/// Terms without the slot are refused before any PDF is written, by both
/// entry points of generation.
#[test]
fn r_ct_01_generation_without_the_recovery_slot_is_refused() {
    let without: Vec<TermsBlock> = agreement()
        .into_iter()
        .filter(|b| !matches!(b, TermsBlock::Slot(..)))
        .collect();
    let t = terms(without);
    assert_eq!(t.missing_slots(), vec![ClauseSlot::Recovery]);
    assert_eq!(
        render(&t),
        Err(RenderError::MissingSlot(ClauseSlot::Recovery))
    );
    assert_eq!(
        render_with_digest(&t).map(|(_, d)| d),
        Err(RenderError::MissingSlot(ClauseSlot::Recovery))
    );
}

/// The slot's wording stays the pending marker until legal review: a
/// clause whose text happens to match does not stand in for the slot.
#[test]
fn r_ct_01_a_clause_with_the_slot_text_does_not_fill_the_slot() {
    let t = terms(vec![
        TermsBlock::Heading("Sub-grant agreement for proposal 7".to_owned()),
        TermsBlock::Clause(RECOVERY_PENDING.to_owned()),
    ]);
    assert_eq!(
        render(&t),
        Err(RenderError::MissingSlot(ClauseSlot::Recovery))
    );
}

/// Empty terms lack every clause their template requires.
#[test]
fn r_ct_01_empty_terms_lack_every_slot() {
    let mut t = terms(Vec::new());
    assert_eq!(t.missing_slots(), vec![ClauseSlot::Recovery]);
    t.template = ContractTemplate::Annexe6MouV2;
    assert_eq!(t.missing_slots(), ClauseSlot::ALL.to_vec());
}
