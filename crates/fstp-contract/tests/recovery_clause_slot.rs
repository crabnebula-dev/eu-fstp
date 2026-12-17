//! R-CT-01, `contracts.md` Recovery after a false declaration: every
//! generated agreement carries the recovery clause slot, the way I-49
//! requires the flow-down clauses, and rendering refuses terms without it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code asserts on known-good values"
)]

use fstp_contract::render::{RECOVERY_PENDING, agreement_blocks, render_with_digest};
use fstp_contract::{AgreementValues, ClauseSlot, ContractTerms, RenderError, TermsBlock, render};
use fstp_pdf::{BlockKind, Letterhead};

fn terms(blocks: Vec<TermsBlock>) -> ContractTerms {
    ContractTerms {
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
    agreement_blocks(&AgreementValues {
        proposal: "7",
        currency: "EUR",
        amount: "50000.00",
        plan: "3",
    })
}

/// The generated agreement holds the slot, and the document the PDF is
/// written from shows its pending text as a clause paragraph.
#[test]
fn r_ct_01_rendered_agreement_contains_the_recovery_slot() {
    let t = terms(agreement());
    assert!(t.blocks.contains(&TermsBlock::Slot(ClauseSlot::Recovery)));
    assert_eq!(t.missing_slots(), Vec::<ClauseSlot>::new());
    let doc = t.document();
    let slot: Vec<_> = doc
        .blocks
        .iter()
        .filter(|b| b.text == RECOVERY_PENDING)
        .collect();
    assert_eq!(slot.len(), 1);
    assert_eq!(slot.first().map(|b| b.kind), Some(BlockKind::Paragraph));
    let bytes = render(&t).unwrap();
    assert!(bytes.starts_with(b"%PDF-"));
}

/// Terms without the slot are refused before any PDF is written, by both
/// entry points of generation.
#[test]
fn r_ct_01_generation_without_the_recovery_slot_is_refused() {
    let without: Vec<TermsBlock> = agreement()
        .into_iter()
        .filter(|b| !matches!(b, TermsBlock::Slot(_)))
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

/// Empty terms lack every slot of `ClauseSlot::ALL`.
#[test]
fn r_ct_01_empty_terms_lack_every_slot() {
    assert_eq!(terms(Vec::new()).missing_slots(), ClauseSlot::ALL.to_vec());
}
