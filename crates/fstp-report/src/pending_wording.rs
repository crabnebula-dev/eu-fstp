//! Pending wording, beside the approved store (ADR-036 section 10,
//! issue 103).
//!
//! The store of [`crate::wording`] holds approved texts only. The
//! applicant declaration (R-SB-05) waits for its approval, and a record
//! already names its wording version, so each version leads to one text
//! here. TODO(legal): every text of this module is a placeholder. An
//! approved text moves to the store under a new version.
//!
//! The versions are those of [`DeclarationWording`], so the domain refuses
//! a version that has no text here. One text serves every programme for now. A version's text never
//! changes: a new text gets a new version, and the older ones stay.

use fstp_domain::proposal::DeclarationWording;

/// One pending text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingWording {
    version: DeclarationWording,
    text: &'static str,
}

impl PendingWording {
    /// The wording version a record names.
    pub const fn version(&self) -> u32 {
        self.version.0
    }

    /// The text of the version.
    pub const fn text(&self) -> &'static str {
        self.text
    }
}

/// The applicant declaration shown now, and the only version a new
/// declaration may name.
pub const APPLICANT_DECLARATION: PendingWording = PendingWording {
    version: DeclarationWording::CURRENT,
    text: crate::wording::trim_newline(include_str!(
        "../pending-wording/applicant-declaration.v1.txt"
    )),
};

/// Every version of the applicant declaration, the current one included.
static APPLICANT_DECLARATIONS: [PendingWording; 1] = [APPLICANT_DECLARATION];

/// The applicant declaration of `version`, or `None` when no text has it.
pub fn applicant_declaration(version: u32) -> Option<&'static PendingWording> {
    APPLICANT_DECLARATIONS
        .iter()
        .find(|w| w.version() == version)
}
