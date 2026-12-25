//! Section 12 of the Horizon Europe Guide names every reader of a
//! proposal: the coordinator's team, the reviewers, the ranking
//! committee, the independent review committee, the AI assessment and
//! the EU control bodies (R-GA-01, issue #107). Section 6 says what
//! happens after an independent review concern (R-IR-02).
//!
//! The list is legal wording. Its `TODO(legal)` marker keeps the profile
//! pending, so a programme on it cannot activate until Daniel approves
//! the list (Q6, I-66).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod support;

use fstp_guide::{FunderProfile, HORIZON_EUROPE, ProfileError, ProfileFiles, ProfileSource};
use support::{SPEC_TEMPLATE, guide, supersafe_inputs};

/// The readers passage of section 12, as the SuperSAFE inputs render it.
const READERS_SNAPSHOT: &str = "<p>Proposals are confidential. Only these people and bodies read them, each for their part of the call:</p>\
<ul>\
<li>the coordinator's team at <span class=\"guide-value\">Synthetic coordinator name</span>, which runs the call, checks eligibility and handles complaints,</li>\
<li>the reviewers assigned to your proposal,</li>\
<li>the committee that ranks proposals: depending on the call's rules, its members read your full proposal or only a summary, the scores, the amount you request and the reviewers' reasons,</li>\
<li>for selected proposals, the independent review committee,</li>\
<li>an AI system that produces findings for the reviewers, and the company that provides it,</li>\
<li>the granting authority and the EU bodies entitled to check or audit the action, such as OLAF and the European Court of Auditors.</li>\
</ul>\
<p>Before your proposal reaches the AI system, the platform replaces the names, contact details, bank details and addresses it recognises with placeholders. A name it does not recognise, such as that of a person outside your team, reaches the AI system as written.</p>\
<p>TODO(legal): approve this list of the people and bodies who read proposals.</p>\
<p>Identity data is requested only at contract negotiation.</p>";

/// The sentences section 6 adds for an independent review concern.
const CONCERN: &str = "If it raises a concern, we tell you. If a later call of this programme is already published, your proposal returns to independent review when that call opens. Otherwise it is declined.";

/// The marker line of the readers list in the template.
const READERS_MARKER: &str =
    "TODO(legal): approve this list of the people and bodies who read proposals.\n";

/// The rendered HTML of the SuperSAFE Guide.
fn page() -> String {
    guide(&supersafe_inputs().unwrap())
        .unwrap_or_else(|e| panic!("{e}"))
        .html
}

/// The text of `html` from the heading that holds `from` up to the next
/// heading of level 2.
fn section<'a>(html: &'a str, from: &str) -> &'a str {
    let start = html.find(from).unwrap_or_else(|| panic!("no {from}"));
    let end = html[start..]
        .find("<h2")
        .map_or(html.len(), |at| start + at);
    &html[start..end]
}

/// Whether `text` holds something shaped like a spec ID: one to three
/// capital letters, a hyphen and a digit, as in P-04, I-66 or ADR-033.
fn spec_id(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    (0..b.len()).find_map(|i| {
        let letters = b[i..].iter().take_while(|c| c.is_ascii_uppercase()).count();
        let starts_word = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let rest = &b[i + letters..];
        let shaped = starts_word
            && (1..=3).contains(&letters)
            && rest.first() == Some(&b'-')
            && rest.get(1).is_some_and(u8::is_ascii_digit);
        shaped.then(|| &text[i..(i + letters + 2).min(text.len())])
    })
}

/// A profile source over one template text.
struct Over(String);

impl ProfileSource for Over {
    fn files(&self, _name: &str) -> Result<ProfileFiles<'_>, ProfileError> {
        Ok(ProfileFiles {
            guide: self.0.as_bytes(),
        })
    }
}

/// The spec template with every `TODO(legal)` line removed, except the
/// readers marker when `keep_readers` holds.
fn without_markers(keep_readers: bool) -> FunderProfile {
    let text: String = SPEC_TEMPLATE
        .split_inclusive('\n')
        .filter(|line| {
            !line.starts_with(fstp_guide::LEGAL_MARKER) || (keep_readers && *line == READERS_MARKER)
        })
        .collect();
    Over(text).profile(HORIZON_EUROPE).unwrap()
}

/// R-GA-01, #107: section 12 of the rendered Guide holds the readers
/// passage exactly, once, with the coordinator's name bound in.
#[test]
fn r_ga_01_guide_section_12_names_every_reader() {
    let html = page();
    let s12 = section(&html, "12. Data protection and confidentiality");
    assert_eq!(s12.matches(READERS_SNAPSHOT).count(), 1, "{s12}");
    assert_eq!(html.matches(READERS_SNAPSHOT).count(), 1);
    assert!(
        !html.contains("They are shared only with assigned reviewers"),
        "the old two-reader sentence is gone"
    );
}

/// R-IR-02, #107: the ranking passage of section 6 says that an
/// independent review concern is sent to the applicant and that the
/// proposal moves to the next call or is declined.
#[test]
fn r_ir_02_guide_says_what_follows_an_independent_review_concern() {
    let html = page();
    let s6 = section(&html, "6. How proposals are evaluated");
    let ranking = s6.find("Ranking and independent review").unwrap();
    let concern = s6.find(CONCERN).expect("the concern sentences");
    assert!(concern > ranking, "they stand in the ranking passage");
    assert!(
        s6.contains("Proposals without answers in time move to the next call."),
        "the stage 2 deferral passage stays"
    );
}

/// The template's own applicant text: the body after the header, which
/// is never rendered, with every `{{...}}` placeholder taken out. What
/// remains is the text the template itself puts in front of applicants.
fn template_text() -> String {
    let body = SPEC_TEMPLATE
        .split_once("\n---\n")
        .map_or(SPEC_TEMPLATE, |(_, body)| body);
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let close = rest[open..].find("}}").expect("an unclosed placeholder");
        out.push(' ');
        rest = &rest[open + close + 2..];
    }
    out.push_str(rest);
    out
}

/// R-GA-01, #107: the changed applicant text names no spec ID, and
/// neither does any text the template itself writes. Values bound into
/// placeholders come from the programme, not the template. The check
/// itself finds an ID in a text that holds one.
#[test]
fn r_ga_01_readers_and_concern_text_hold_no_spec_id() {
    assert_eq!(spec_id(READERS_SNAPSHOT), None, "{READERS_SNAPSHOT}");
    assert_eq!(spec_id(CONCERN), None, "{CONCERN}");
    let text = template_text();
    assert!(text.contains("Only these people and bodies read them"));
    assert!(!text.contains("{{"), "every placeholder is taken out");
    assert_eq!(spec_id(&text), None);
    assert_eq!(spec_id("see P-04 here"), Some("P-0"));
    assert_eq!(spec_id("ADR-033"), Some("ADR-0"));
    assert_eq!(spec_id("Funding & Tenders, COVID-free, X-ray"), None);
}

/// Q6, I-66, #107: the readers marker alone keeps the profile pending,
/// so a programme cannot activate before the list is approved. Without
/// any marker the profile is no longer pending.
#[test]
fn i66_readers_marker_alone_keeps_the_guide_pending() {
    assert!(SPEC_TEMPLATE.contains(READERS_MARKER));
    assert!(without_markers(true).legal_wording_pending());
    assert!(!without_markers(false).legal_wording_pending());
}
