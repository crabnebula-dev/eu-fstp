//! R-SB-05 (ADR-036 section 10): the pending applicant declaration texts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::proposal::DeclarationWording;
use fstp_report::pending_wording::{APPLICANT_DECLARATION, applicant_declaration};
use fstp_report::wording;

/// R-SB-05: records name version 1, so its text never changes. A new text
/// needs a new version.
#[test]
fn r_sb_05_declaration_version_1_never_changes() {
    let w = applicant_declaration(1).unwrap();
    let hex: String = fstp_crypto::sha256(w.text().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "7bf8d4f0535d14d5ff24b91fbc4dfdb4f8e9db89eedf98b49dc2537e0eb6c84a"
    );
}

/// R-SB-05: the text shown now resolves from its own version, and a
/// version without a text resolves to nothing.
#[test]
fn r_sb_05_only_known_declaration_versions_resolve() {
    assert_eq!(
        applicant_declaration(APPLICANT_DECLARATION.version()),
        Some(&APPLICANT_DECLARATION)
    );
    for unknown in [0, 2, u32::MAX] {
        assert_eq!(applicant_declaration(unknown), None);
    }
}

/// R-SB-05: every version the domain takes has a text, and the version a
/// new declaration names is the one shown.
#[test]
fn r_sb_05_every_known_declaration_version_has_a_text() {
    for known in DeclarationWording::KNOWN {
        let w = applicant_declaration(known.0);
        assert!(w.is_some_and(|w| !w.text().is_empty()), "{known:?}");
    }
    assert!(DeclarationWording::CURRENT.is_known());
    assert_eq!(
        APPLICANT_DECLARATION.version(),
        DeclarationWording::CURRENT.0
    );
}

/// R-SB-05, ADR-036: the pending text says that it is pending, and the
/// approved store does not hold it.
#[test]
fn r_sb_05_the_pending_declaration_is_not_approved() {
    let text = APPLICANT_DECLARATION.text();
    assert!(text.starts_with("Wording pending legal review."), "{text}");
    assert!(wording::all().iter().all(|w| w.text() != text));
}
