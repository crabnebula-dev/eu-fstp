//! The contract PDF, revision 0 (R-CT-01, M5 design section 3.1 step 1).
//!
//! The terms come from the template the call froze ([`crate::template`])
//! and the agreed plan version. This module only lays them out through
//! `fstp-pdf`, which renders the same terms to the same bytes. It supplies
//! no clause wording.

use fstp_domain::ContractTemplate;
use fstp_pdf::{Block, BlockKind, Document, Letterhead, SignatureField, WriteError};

use crate::digest::Digest;
use crate::template::{ClauseSlot, required};

/// One block of the terms.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TermsBlock {
    /// A section heading.
    Heading(String),
    /// A clause.
    Clause(String),
    /// A clause the template names, with its text.
    Slot(ClauseSlot, String),
}

impl TermsBlock {
    /// The words the block shows.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            TermsBlock::Heading(t) | TermsBlock::Clause(t) | TermsBlock::Slot(_, t) => t,
        }
    }
}

/// The terms of one contract version, ready to render.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContractTerms {
    /// The template the terms come from, which says what they must carry.
    pub template: ContractTemplate,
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

/// Why rendering failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// `fstp-pdf` refused the document.
    Pdf(WriteError),
    /// The terms lack a clause their template requires.
    MissingSlot(ClauseSlot),
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RenderError::Pdf(e) => write!(f, "contract rendering failed: {e:?}"),
            RenderError::MissingSlot(s) => {
                write!(
                    f,
                    "contract rendering failed: the terms lack the {} clause",
                    s.name()
                )
            }
        }
    }
}

impl std::error::Error for RenderError {}

impl ContractTerms {
    /// The clauses the template requires and these terms lack, in order.
    #[must_use]
    pub fn missing_slots(&self) -> Vec<ClauseSlot> {
        let held = |s: ClauseSlot| {
            self.blocks
                .iter()
                .any(|b| matches!(b, TermsBlock::Slot(c, _) if *c == s))
        };
        required(self.template)
            .iter()
            .copied()
            .filter(|s| !held(*s))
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
                .map(|b| Block {
                    kind: match b {
                        TermsBlock::Heading(_) => BlockKind::Heading1,
                        TermsBlock::Clause(_) | TermsBlock::Slot(..) => BlockKind::Paragraph,
                    },
                    text: b.text().to_owned(),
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
/// [`RenderError::MissingSlot`] when the terms lack a clause their
/// template requires, and [`RenderError::Pdf`] when `fstp-pdf` refuses the
/// document.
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
