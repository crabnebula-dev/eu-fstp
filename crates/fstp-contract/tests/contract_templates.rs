//! R-CT-01, I-49, ADR-039: the texts of the contract templates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code asserts on known-good values"
)]

use fstp_contract::template::{MAX_TEXT_BYTES, parse, required, text};
use fstp_contract::{
    AgreementValues, ClauseSlot, ContractTerms, RenderError, TemplateError, TermsBlock,
    agreement_blocks, render,
};
use fstp_domain::ContractTemplate;
use fstp_pdf::Letterhead;

const VALUES: AgreementValues<'_> = AgreementValues {
    proposal: "7",
    currency: "EUR",
    amount: "50000.00",
    plan: "3",
};

fn terms(template: ContractTemplate) -> ContractTerms {
    ContractTerms {
        template,
        title: "Sub-grant agreement for proposal 7, version 1".to_owned(),
        blocks: agreement_blocks(template, &VALUES).unwrap(),
        parties: vec![
            ("lead".to_owned(), "Lead applicant".to_owned()),
            ("signatory".to_owned(), "Contract signatory".to_owned()),
        ],
        letterhead: Letterhead::default(),
    }
}

/// R-CT-01: published calls and ledger records name a version, so its text
/// never changes. A new text needs a new version.
#[test]
fn r_ct_01_a_template_version_never_changes() {
    for t in ContractTemplate::KNOWN {
        let want = match t {
            ContractTemplate::Annexe6MouV1 => {
                "6f7d496af974c26b5ff361bb64e79b6a8244aa78655ba15152c29eb31e4ecb82"
            }
            ContractTemplate::Annexe6MouV2 => {
                "63b232912d6d886c23e636fd87ad40b81013e575212321434bfcccbafe04ef70"
            }
        };
        let got = fstp_contract::digest::sha256(text(*t).as_bytes()).hex();
        assert_eq!(got, want, "{t:?}");
    }
}

/// R-CT-01: version 1 shows what every contract showed before templates
/// chose the text.
#[test]
fn r_ct_01_version_1_is_the_layout_before_templates() {
    assert_eq!(
        agreement_blocks(ContractTemplate::Annexe6MouV1, &VALUES).unwrap(),
        vec![
            TermsBlock::Heading("Sub-grant agreement for proposal 7".to_owned()),
            TermsBlock::Clause("Granted amount: EUR 50000.00.".to_owned()),
            TermsBlock::Clause("Agreed plan version: 3.".to_owned()),
            TermsBlock::Clause("Clause texts pending legal review.".to_owned()),
            TermsBlock::Slot(
                ClauseSlot::Recovery,
                "Recovery of the grant after a false declaration: clause text pending legal \
                 review."
                    .to_owned()
            ),
        ]
    );
}

/// R-CT-01, I-49: every known template parses, opens with a heading,
/// carries what it requires and renders. Two versions give two documents.
#[test]
fn r_ct_01_every_known_template_renders_its_own_text() {
    let mut seen = Vec::new();
    for t in ContractTemplate::KNOWN {
        let terms = terms(*t);
        assert!(
            matches!(terms.blocks.first(), Some(TermsBlock::Heading(_))),
            "{t:?}"
        );
        assert_eq!(terms.missing_slots(), Vec::new(), "{t:?}");
        let pdf = render(&terms).unwrap();
        assert!(!seen.contains(&pdf), "{t:?} repeats another version");
        seen.push(pdf);
    }
}

/// I-49: version 2 without any one required clause is not rendered, and
/// the refusal names the clause.
#[test]
fn i49_version_2_without_any_one_clause_is_refused() {
    let t = ContractTemplate::Annexe6MouV2;
    assert_eq!(required(t), ClauseSlot::ALL);
    for clause in required(t) {
        let mut terms = terms(t);
        terms
            .blocks
            .retain(|b| !matches!(b, TermsBlock::Slot(c, _) if c == clause));
        assert_eq!(
            render(&terms),
            Err(RenderError::MissingSlot(*clause)),
            "{clause:?}"
        );
    }
}

/// R-CT-01: no clause of a shipped template claims a text yet.
#[test]
fn r_ct_01_every_named_clause_says_that_it_is_pending() {
    for t in ContractTemplate::KNOWN {
        assert!(text(*t).contains("TODO(legal)"), "{t:?}");
        for b in agreement_blocks(*t, &VALUES).unwrap() {
            assert!(!b.text().contains("TODO"), "a comment shows: {b:?}");
            if let TermsBlock::Slot(_, words) = &b {
                assert!(
                    words.ends_with(": clause text pending legal review."),
                    "{b:?}"
                );
            }
        }
    }
}

/// ADR-039: a value that looks like a slot or a clause stays text.
#[test]
fn r_ct_01_a_value_is_inserted_once_as_text() {
    let values = AgreementValues {
        proposal: "{{amount}}\n[recovery] x",
        ..VALUES
    };
    let blocks = agreement_blocks(ContractTemplate::Annexe6MouV1, &values).unwrap();
    assert_eq!(
        blocks.first(),
        Some(&TermsBlock::Heading(
            "Sub-grant agreement for proposal {{amount}}\n[recovery] x".to_owned()
        ))
    );
    assert_eq!(blocks.len(), 5);
}

/// ADR-039: the parser refuses each malformed text by its own reason.
#[test]
fn r_ct_01_a_malformed_text_is_refused() {
    let long = "x".repeat(MAX_TEXT_BYTES + 1);
    for (bad, want) in [
        ("", TemplateError::Size),
        ("// only a comment\n\n", TemplateError::Size),
        (long.as_str(), TemplateError::Size),
        ("#  \n", TemplateError::EmptyLine),
        ("[recovery]\n", TemplateError::EmptyLine),
        ("[unknown] words", TemplateError::UnknownClause),
        ("[recovery words", TemplateError::UnknownClause),
        (
            "[recovery] a\n[recovery] b",
            TemplateError::RepeatedClause(ClauseSlot::Recovery),
        ),
        ("for {{nothing}}", TemplateError::UnknownSlot),
        ("for {{ plan }}", TemplateError::UnknownSlot),
        ("for {{plan", TemplateError::UnclosedSlot),
        ("for {{plan\n}}", TemplateError::UnclosedSlot),
        ("for plan}}", TemplateError::StrayClose),
        ("}} {{plan}}", TemplateError::StrayClose),
    ] {
        let shown: String = bad.chars().take(40).collect();
        assert_eq!(parse(bad), Err(want), "{shown:?}");
    }
}
