//! R-SB-06 as amended by ADR-040: only a signed-in account starts a
//! draft. The served cell answers the former signed-out draft routes and
//! their page exactly as it answers a path no route names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_cell::http::pages::PAGE_PATHS;
use fstp_cell::routes::memory::LocalCell;
use fstp_http::{Method, Request, RequestTarget, Response};

const CELL: [u8; 16] = [0xB6; 16];
const HOST: &str = "tenant-b.fstp.test";

fn request(method: &str, path: &str, body: &[u8]) -> Request {
    let m = Method::from_bytes(method.as_bytes()).unwrap();
    let mut req = Request::new(m, RequestTarget::origin(path).unwrap())
        .try_with_header("host", HOST)
        .unwrap();
    if method != "GET" {
        req = req
            .try_with_header("origin", format!("https://{HOST}"))
            .unwrap()
            .try_with_header("content-type", "application/json")
            .unwrap();
        req.body = body.to_vec();
    }
    req
}

fn answer(r: &Response) -> (u16, Vec<u8>) {
    (r.status.as_u16(), r.body.clone())
}

/// R-SB-06, ADR-040: each former draft route, with a well-formed body,
/// answers exactly as a path no route names. A live registration route
/// with the same shape of request answers otherwise, so the comparison
/// can tell a served route from an unknown one.
#[test]
fn r_sb_06_former_draft_routes_answer_as_unknown_paths() {
    let c = LocalCell::start(CELL, HOST).unwrap();
    let token = "5a".repeat(32);
    let unknown = answer(&c.serve(request("POST", "/auth/nowhere", b"{}")));
    let live = answer(&c.serve(request(
        "POST",
        "/auth/signup/options",
        br#"{"email":"applicant@example.test"}"#,
    )));
    assert_ne!(live, unknown, "control: a live route is told apart");
    for (path, body) in [
        (
            "/auth/drafts",
            r#"{"call":"00000000000000000000000000000001"}"#.to_owned(),
        ),
        ("/auth/drafts/open", format!(r#"{{"token":"{token}"}}"#)),
        (
            "/auth/drafts/save",
            format!(r#"{{"narrative":"n","summary":"s","title":"t","token":"{token}"}}"#),
        ),
        ("/auth/drafts/discard", format!(r#"{{"token":"{token}"}}"#)),
    ] {
        let got = answer(&c.serve(request("POST", path, body.as_bytes())));
        assert_eq!(got, unknown, "POST {path}");
    }
}

/// R-SB-06, ADR-040: the shell serves no draft page, and still serves the
/// sign-in and sign-up pages the public call page links to.
#[test]
fn r_sb_06_shell_serves_no_draft_page() {
    assert!(!PAGE_PATHS.contains(&"/auth/draft"));
    assert!(PAGE_PATHS.contains(&"/auth/signup"), "control");
    assert!(PAGE_PATHS.contains(&"/auth/login"), "control");
}
