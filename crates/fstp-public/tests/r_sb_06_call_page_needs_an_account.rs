//! R-SB-06 as amended by ADR-040: only a signed-in account starts a
//! draft, so the public call page offers sign-in and registration only.
//! Both links return to the call's applicant page through `?next=`.
//! Every name and text is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod support;

use fstp_public::{PublicPage, render_html};
use support::{chrome, count, sample_view};

/// The call page of `id` in the sample view, as text.
fn call_page(id: &str) -> String {
    let view = sample_view(true);
    match render_html(&view, &PublicPage::Call(id.to_owned()), &chrome()) {
        Ok(doc) => doc.as_str().to_owned(),
        Err(e) => panic!("the call page of {id}: {e}"),
    }
}

/// R-SB-06, ADR-040: the call page links sign-in and registration, each
/// returning to the call, and nothing else that starts a draft.
#[test]
fn r_sb_06_public_call_page_offers_sign_in_and_signup_only() {
    let html = call_page("3");
    assert_eq!(
        count(&html, r#"href="/auth/login?next=%2Fapp%2Fcalls%2F3""#),
        1,
        "one sign-in link returning to the call"
    );
    assert_eq!(
        count(&html, r#"href="/auth/signup?next=%2Fapp%2Fcalls%2F3""#),
        1,
        "one registration link returning to the call"
    );
    assert_eq!(
        count(&html, "/auth/draft"),
        0,
        "no draft without an account"
    );
    assert_eq!(
        count(&html, "no account needed"),
        0,
        "no offer to write signed out"
    );
}

/// ADR-040: the return path is one percent-encoded query value, so a call
/// id with a reserved character cannot add a query member or a segment.
#[test]
fn r_sb_06_return_path_encodes_the_whole_call_path() {
    for c in &sample_view(true).open_calls {
        let html = call_page(&c.id);
        let start = html
            .find("/auth/login?next=")
            .unwrap_or_else(|| panic!("call {}: no sign-in link", c.id));
        let href = &html[start..];
        let end = href.find('"').unwrap_or(href.len());
        let value = &href["/auth/login?next=".len()..end];
        assert!(
            value.starts_with("%2Fapp%2Fcalls%2F"),
            "call {}: {value}",
            c.id
        );
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"%-._~".contains(&b)),
            "call {}: a raw reserved byte in {value}",
            c.id
        );
    }
}
