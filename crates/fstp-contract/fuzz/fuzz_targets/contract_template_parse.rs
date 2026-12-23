//! Fuzz target `contract_template_parse` of `fstp-contract` (ADR-039,
//! R-CT-01, TH-26).
//!
//! Over arbitrary bytes taken as a contract template text:
//!
//! - parsing never panics, and one input always gives the same answer;
//! - an accepted text shows at least one line, and no line is empty;
//! - no clause appears twice;
//! - the shown lines, written out again, parse to the same lines.

#![no_main]

use fstp_contract::template::{LineKind, Piece, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let first = parse(text);
    assert_eq!(first, parse(text), "the parser is not deterministic");
    let Ok(lines) = first else {
        return;
    };
    assert!(!lines.is_empty());
    let mut clauses = Vec::new();
    let mut written = String::new();
    for l in &lines {
        assert!(!l.pieces.is_empty());
        match l.kind {
            LineKind::Heading => written.push_str("# "),
            LineKind::Paragraph => {}
            LineKind::Clause(c) => {
                assert!(!clauses.contains(&c), "a clause repeats");
                clauses.push(c);
                written.push('[');
                written.push_str(c.name());
                written.push_str("] ");
            }
        }
        for p in &l.pieces {
            match p {
                Piece::Text(t) => written.push_str(t),
                Piece::Slot(s) => {
                    written.push_str("{{");
                    written.push_str(s.name());
                    written.push_str("}}");
                }
            }
        }
        written.push('\n');
    }
    assert_eq!(parse(&written).as_ref(), Ok(&lines), "a text reads back");
});
