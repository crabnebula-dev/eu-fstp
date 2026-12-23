//! The texts of the contract templates (P-29, R-CT-01, I-49, ADR-039).
//!
//! `fstp_domain::contract_template` lists the known templates. Each has
//! one text file here, compiled in, and the list of clauses its text must
//! carry. A version's text never changes: a new text gets a new version.
//! `TODO(legal)`: every clause text comes from the signed grant agreement
//! and legal review (`contracts.md`, I-49).
//!
//! A text has one block per line:
//!
//! - `# words` is a heading;
//! - `[clause_name] words` is a clause of the closed list [`ClauseSlot`];
//! - `// words` is a comment, which no document shows;
//! - any other line is a paragraph. A blank line only separates.
//!
//! Words hold slots written `{{name}}`, from the closed list [`Slot`].
//! [`parse`] refuses anything else (fuzz target `contract_template_parse`),
//! and values are inserted once, as text.

use fstp_domain::ContractTemplate;

use crate::render::{AgreementValues, TermsBlock};

/// A clause a contract carries by name. Rendering refuses terms that lack
/// one their template requires
/// ([`ContractTerms::missing_slots`](crate::ContractTerms::missing_slots)).
/// The flow-down clauses have the names of the obligations a programme
/// lists (I-49).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClauseSlot {
    /// The licence obligations of the deliverables (P-26).
    Licences,
    /// The hardship contribution (P-27).
    Hardship,
    /// The payment mode (P-20).
    PaymentMode,
    /// Moving amounts between milestones of one task (P-66).
    Reallocation,
    /// The operator may recover the grant when the applicant declaration
    /// proves false (`contracts.md` Recovery after a false declaration).
    Recovery,
    /// Flow-down: conflict of interests.
    ConflictOfInterests,
    /// Flow-down: confidentiality and security.
    ConfidentialityAndSecurity,
    /// Flow-down: ethics and values.
    EthicsAndValues,
    /// Flow-down: visibility of EU funding.
    VisibilityOfEuFunding,
    /// Flow-down: specific rules for carrying out the action.
    SpecificRules,
    /// Flow-down: information obligations.
    InformationObligations,
    /// Flow-down: record-keeping.
    RecordKeeping,
    /// Flow-down: access rights of the granting authority and the bodies
    /// `contracts.md` names.
    AccessRights,
}

impl ClauseSlot {
    /// Every clause, in agreement order.
    pub const ALL: &[ClauseSlot] = &[
        ClauseSlot::Licences,
        ClauseSlot::Hardship,
        ClauseSlot::PaymentMode,
        ClauseSlot::Reallocation,
        ClauseSlot::Recovery,
        ClauseSlot::ConflictOfInterests,
        ClauseSlot::ConfidentialityAndSecurity,
        ClauseSlot::EthicsAndValues,
        ClauseSlot::VisibilityOfEuFunding,
        ClauseSlot::SpecificRules,
        ClauseSlot::InformationObligations,
        ClauseSlot::RecordKeeping,
        ClauseSlot::AccessRights,
    ];

    /// The name between the brackets of a text.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            ClauseSlot::Licences => "licences",
            ClauseSlot::Hardship => "hardship",
            ClauseSlot::PaymentMode => "payment_mode",
            ClauseSlot::Reallocation => "reallocation",
            ClauseSlot::Recovery => "recovery",
            ClauseSlot::ConflictOfInterests => "conflict_of_interests",
            ClauseSlot::ConfidentialityAndSecurity => "confidentiality_and_security",
            ClauseSlot::EthicsAndValues => "ethics_and_values",
            ClauseSlot::VisibilityOfEuFunding => "visibility_of_eu_funding",
            ClauseSlot::SpecificRules => "specific_rules_for_carrying_out_the_action",
            ClauseSlot::InformationObligations => "information_obligations",
            ClauseSlot::RecordKeeping => "record_keeping",
            ClauseSlot::AccessRights => "access_rights",
        }
    }

    fn from_name(name: &str) -> Option<ClauseSlot> {
        ClauseSlot::ALL.iter().copied().find(|c| c.name() == name)
    }
}

/// A value a text shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// `{{proposal}}`.
    Proposal,
    /// `{{currency}}`.
    Currency,
    /// `{{amount}}`.
    Amount,
    /// `{{plan}}`.
    Plan,
}

impl Slot {
    const ALL: [Slot; 4] = [Slot::Proposal, Slot::Currency, Slot::Amount, Slot::Plan];

    /// The name between the braces.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Slot::Proposal => "proposal",
            Slot::Currency => "currency",
            Slot::Amount => "amount",
            Slot::Plan => "plan",
        }
    }

    const fn value<'a>(self, v: &AgreementValues<'a>) -> &'a str {
        match self {
            Slot::Proposal => v.proposal,
            Slot::Currency => v.currency,
            Slot::Amount => v.amount,
            Slot::Plan => v.plan,
        }
    }
}

/// One piece of a line: fixed words or a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    /// Fixed words.
    Text(&'a str),
    /// A slot.
    Slot(Slot),
}

/// What a line of a text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    /// A heading.
    Heading,
    /// A paragraph.
    Paragraph,
    /// A named clause.
    Clause(ClauseSlot),
}

/// One shown line of a parsed text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line<'a> {
    /// What it is.
    pub kind: LineKind,
    /// Its words, in order.
    pub pieces: Vec<Piece<'a>>,
}

/// Why a text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateError {
    /// The text shows nothing, or is longer than [`MAX_TEXT_BYTES`].
    Size,
    /// A heading or a clause has no words.
    EmptyLine,
    /// A line starts with `[` and names no clause of [`ClauseSlot`].
    UnknownClause,
    /// A clause appears twice.
    RepeatedClause(ClauseSlot),
    /// A `{{name}}` names no slot of [`Slot`].
    UnknownSlot,
    /// A `{{` has no closing `}}` on its line.
    UnclosedSlot,
    /// A `}}` closes nothing.
    StrayClose,
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TemplateError::Size => f.write_str("the text is empty or too long"),
            TemplateError::EmptyLine => f.write_str("a heading or clause has no words"),
            TemplateError::UnknownClause => f.write_str("a line names an unknown clause"),
            TemplateError::RepeatedClause(c) => write!(f, "the {} clause repeats", c.name()),
            TemplateError::UnknownSlot => f.write_str("a line names an unknown slot"),
            TemplateError::UnclosedSlot => f.write_str("a slot is not closed"),
            TemplateError::StrayClose => f.write_str("a slot closes without opening"),
        }
    }
}

impl std::error::Error for TemplateError {}

/// The longest text, in bytes.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Splits a text into its shown lines (module documentation).
///
/// # Errors
///
/// A [`TemplateError`] naming the first rule the text breaks.
pub fn parse(text: &str) -> Result<Vec<Line<'_>>, TemplateError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(TemplateError::Size);
    }
    let mut out: Vec<Line<'_>> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let (kind, words) = if let Some(words) = line.strip_prefix('#') {
            (LineKind::Heading, words)
        } else if let Some(named) = line.strip_prefix('[') {
            let (name, words) = named.split_once(']').ok_or(TemplateError::UnknownClause)?;
            let clause = ClauseSlot::from_name(name).ok_or(TemplateError::UnknownClause)?;
            if out.iter().any(|l| l.kind == LineKind::Clause(clause)) {
                return Err(TemplateError::RepeatedClause(clause));
            }
            (LineKind::Clause(clause), words)
        } else {
            (LineKind::Paragraph, line)
        };
        let words = words.trim();
        if words.is_empty() {
            return Err(TemplateError::EmptyLine);
        }
        out.push(Line {
            kind,
            pieces: pieces(words)?,
        });
    }
    if out.is_empty() {
        return Err(TemplateError::Size);
    }
    Ok(out)
}

/// Splits the words of one line into fixed words and slots.
fn pieces(mut rest: &str) -> Result<Vec<Piece<'_>>, TemplateError> {
    let mut out = Vec::new();
    while let Some((before, from)) = rest.split_once("{{") {
        if before.contains("}}") {
            return Err(TemplateError::StrayClose);
        }
        let (name, after) = from.split_once("}}").ok_or(TemplateError::UnclosedSlot)?;
        let slot = Slot::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .ok_or(TemplateError::UnknownSlot)?;
        if !before.is_empty() {
            out.push(Piece::Text(before));
        }
        out.push(Piece::Slot(slot));
        rest = after;
    }
    if rest.contains("}}") {
        return Err(TemplateError::StrayClose);
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    Ok(out)
}

/// The text of `template`, as its file holds it.
#[must_use]
pub const fn text(template: ContractTemplate) -> &'static str {
    match template {
        ContractTemplate::Annexe6MouV1 => include_str!("../templates/annexe-6-mou.v1.txt"),
        ContractTemplate::Annexe6MouV2 => include_str!("../templates/annexe-6-mou.v2.txt"),
    }
}

/// The clauses a contract on `template` must carry (I-49, `contracts.md`).
/// Version 1 has one line for every other clause.
#[must_use]
pub const fn required(template: ContractTemplate) -> &'static [ClauseSlot] {
    match template {
        ContractTemplate::Annexe6MouV1 => &[ClauseSlot::Recovery],
        ContractTemplate::Annexe6MouV2 => ClauseSlot::ALL,
    }
}

/// The blocks of an agreement on `template` with `values`: the one source
/// of the contract PDF, the open call package and the creator's preview
/// (R-CT-01, R-RP-04, R-PG-01).
///
/// # Errors
///
/// A [`TemplateError`] when the text of the template does not parse.
pub fn agreement_blocks(
    template: ContractTemplate,
    values: &AgreementValues<'_>,
) -> Result<Vec<TermsBlock>, TemplateError> {
    let filled = |pieces: Vec<Piece<'_>>| -> String {
        pieces
            .into_iter()
            .map(|p| match p {
                Piece::Text(t) => t,
                Piece::Slot(s) => s.value(values),
            })
            .collect()
    };
    Ok(parse(text(template))?
        .into_iter()
        .map(|l| {
            let words = filled(l.pieces);
            match l.kind {
                LineKind::Heading => TermsBlock::Heading(words),
                LineKind::Paragraph => TermsBlock::Clause(words),
                LineKind::Clause(c) => TermsBlock::Slot(c, words),
            }
        })
        .collect())
}
