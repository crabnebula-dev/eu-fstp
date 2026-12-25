//! The contract PDF, revision 0 (R-CT-01, M5 design section 3.1 step 1).
//!
//! The terms come from the template and the agreed plan version. This
//! module only lays them out through `fstp-pdf`, which renders the same
//! terms to the same bytes. The platform supplies no clause wording:
//! `TODO(legal)`: the clause texts come from the signed grant agreement
//! and legal review (`contracts.md`, I-49).

use fstp_pdf::{Block, BlockKind, Document, Letterhead, SignatureField, WriteError};

use crate::digest::Digest;

/// One block of the terms.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TermsBlock {
    /// A section heading.
    Heading(String),
    /// A clause.
    Clause(String),
    /// A clause the agreement must carry, whose wording comes from legal
    /// review (`contracts.md` Recovery after a false declaration).
    Slot(ClauseSlot),
}

/// A clause every sub-grant agreement carries, the way I-49 requires
/// its flow-down clauses. Rendering refuses terms that lack one
/// ([`ContractTerms::missing_slots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClauseSlot {
    /// The operator may recover the grant when the applicant declaration
    /// proves false (`contracts.md` Recovery after a false declaration).
    Recovery,
}

impl ClauseSlot {
    /// Every slot, in agreement order.
    pub const ALL: &[ClauseSlot] = &[ClauseSlot::Recovery];

    /// The text the agreement shows for the slot.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            ClauseSlot::Recovery => RECOVERY_PENDING,
        }
    }
}

/// The text of [`ClauseSlot::Recovery`] until legal review.
/// `TODO(legal)`: the clause that lets the operator recover the grant
/// after a false declaration comes from legal review (`contracts.md`).
pub const RECOVERY_PENDING: &str =
    "Recovery of the grant after a false declaration: clause text pending legal review.";

/// The terms of one contract version, ready to render.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContractTerms {
    /// The document title.
    pub title: String,
    /// The blocks, in order.
    pub blocks: Vec<TermsBlock>,
    /// One signature field per party: field name and visible label.
    pub parties: Vec<(String, String)>,
    /// The logos above the text of the first page (ADR-030). Captured
    /// when the version is drafted, so revision 0 renders what the
    /// draft digest names.
    pub letterhead: Letterhead,
}

/// The values the sub-grant agreement layout shows, each already
/// formatted. The contract PDF passes a grant's values. The creator
/// preview passes visible markers for the values a draft cannot know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgreementValues<'a> {
    /// The proposal the agreement is for.
    pub proposal: &'a str,
    /// The currency code of the granted amount.
    pub currency: &'a str,
    /// The granted amount.
    pub amount: &'a str,
    /// The agreed plan version.
    pub plan: &'a str,
}

/// The clause that stands in for every clause text until legal review.
/// `TODO(legal)`: the clause texts come from the signed grant agreement
/// and legal review (`contracts.md`, I-49).
pub const CLAUSES_PENDING: &str = "Clause texts pending legal review.";

/// The heading of the sub-grant agreement for `proposal`.
#[must_use]
pub fn agreement_heading(proposal: &str) -> String {
    format!("Sub-grant agreement for proposal {proposal}")
}

/// The blocks of the sub-grant agreement: one layout for the contract
/// PDF and the creator's contract preview (R-CT-01, R-PG-01).
#[must_use]
pub fn agreement_blocks(v: &AgreementValues<'_>) -> Vec<TermsBlock> {
    vec![
        TermsBlock::Heading(agreement_heading(v.proposal)),
        TermsBlock::Clause(format!("Granted amount: {} {}.", v.currency, v.amount)),
        TermsBlock::Clause(format!("Agreed plan version: {}.", v.plan)),
        TermsBlock::Clause(CLAUSES_PENDING.to_owned()),
        TermsBlock::Slot(ClauseSlot::Recovery),
    ]
}

/// Why rendering failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// `fstp-pdf` refused the document.
    Pdf(WriteError),
    /// The terms lack a clause every agreement carries.
    MissingSlot(ClauseSlot),
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RenderError::Pdf(e) => write!(f, "contract rendering failed: {e:?}"),
            RenderError::MissingSlot(s) => {
                write!(
                    f,
                    "contract rendering failed: the terms lack the {s:?} clause"
                )
            }
        }
    }
}

impl std::error::Error for RenderError {}

impl ContractTerms {
    /// The clauses of [`ClauseSlot::ALL`] these terms lack, in order.
    #[must_use]
    pub fn missing_slots(&self) -> Vec<ClauseSlot> {
        ClauseSlot::ALL
            .iter()
            .copied()
            .filter(|s| !self.blocks.contains(&TermsBlock::Slot(*s)))
            .collect()
    }

    /// The `fstp-pdf` document of these terms.
    #[must_use]
    pub fn document(&self) -> Document {
        Document {
            title: self.title.clone(),
            lang: "en".into(),
            blocks: self
                .blocks
                .iter()
                .map(|b| match b {
                    TermsBlock::Heading(t) => Block {
                        kind: BlockKind::Heading1,
                        text: t.clone(),
                    },
                    TermsBlock::Clause(t) => Block {
                        kind: BlockKind::Paragraph,
                        text: t.clone(),
                    },
                    TermsBlock::Slot(s) => Block {
                        kind: BlockKind::Paragraph,
                        text: s.text().to_owned(),
                    },
                })
                .collect(),
            signature_fields: self
                .parties
                .iter()
                .map(|(name, label)| SignatureField {
                    name: name.clone(),
                    label: label.clone(),
                })
                .collect(),
        }
    }
}

/// Renders revision 0 of `terms`.
///
/// # Errors
///
/// [`RenderError::MissingSlot`] when the terms lack a clause of
/// [`ClauseSlot::ALL`], and [`RenderError::Pdf`] when `fstp-pdf` refuses
/// the document.
pub fn render(terms: &ContractTerms) -> Result<Vec<u8>, RenderError> {
    if let Some(s) = terms.missing_slots().first() {
        return Err(RenderError::MissingSlot(*s));
    }
    fstp_pdf::write_with_letterhead(&terms.document(), &terms.letterhead).map_err(RenderError::Pdf)
}

/// Renders revision 0 and returns it with its digest, the value
/// `ContractSent` records.
///
/// # Errors
///
/// A [`RenderError`] when `fstp-pdf` refuses the document.
pub fn render_with_digest(terms: &ContractTerms) -> Result<(Vec<u8>, Digest), RenderError> {
    let bytes = render(terms)?;
    let d = crate::digest::sha256(&bytes);
    Ok((bytes, d))
}
