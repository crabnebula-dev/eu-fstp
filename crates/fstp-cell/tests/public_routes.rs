//! The cell's public routes answer as the web adapter answers them (exit
//! audit item 9, lane m4/pubtext): the platform stylesheets, the styled
//! "Page not found" page, the route refusal of an unknown `/p` path, the
//! SA-09 redirects and the ADR-021 gate of a ledger with no tenant part.
//! R-NF-03, R-PB-04, I-70, SA-09, ADR-021.
//!
//! The local cell's ledger holds no tenant part, so its organisation port
//! answers, and the default port fails closed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_cell::http::site;
use fstp_cell::routes::memory::LocalCell;
use fstp_http::{Method, Request, RequestTarget, Response};

const CELL: [u8; 16] = [0xB2; 16];
const HOST: &str = "tenant-b.fstp.test";

fn cell() -> LocalCell {
    LocalCell::start(CELL, HOST).unwrap()
}

/// `GET path`, as a script asks for it (no Fetch metadata, no HTML).
fn get(path: &str) -> Request {
    Request::new(Method::GET, RequestTarget::origin(path).unwrap())
        .try_with_header("host", HOST)
        .unwrap()
}

/// `GET path`, as a browser navigates to it.
fn navigate(path: &str) -> Request {
    get(path)
        .try_with_header("sec-fetch-mode", "navigate")
        .unwrap()
        .try_with_header("accept", "text/html")
        .unwrap()
}

fn header<'a>(r: &'a Response, name: &str) -> Option<&'a [u8]> {
    r.headers.get(name).map(|v| v.as_bytes())
}

fn body(r: &Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

/// R-NF-03, I-70: the cell serves each platform sheet at its content
/// address as CSS, and an unknown asset as the web adapter's 404.
#[test]
fn r_nf_03_cell_serves_the_platform_sheets() {
    let c = cell();
    let paths: Vec<&str> = site::sheet_paths().collect();
    assert_eq!(paths.len(), 2);
    for path in paths {
        let r = c.serve(get(path));
        assert_eq!(r.status.as_u16(), 200, "{path}");
        assert_eq!(header(&r, "content-type"), Some(site::CSS.as_bytes()));
        assert_eq!(Some(r.body.as_slice()), site::sheet(path));
    }
    let r = c.serve(get("/app/assets/tokens.css"));
    assert_eq!(r.status.as_u16(), 404);
    assert_eq!(body(&r), r#"{"code":"not_found"}"#);
}

/// ADR-021 decision 3, R-PB-04: with no tenant part and the default port,
/// a `/p` page answers 403 with the "not published yet" page, which links
/// the platform sheets and carries the public CSP. The feed keeps the
/// JSON refusal.
#[test]
fn adr021_cell_with_no_tenant_part_answers_not_published() {
    let c = cell();
    let r = c.serve(get("/p/supersafe/"));
    assert_eq!(r.status.as_u16(), 403);
    let html = body(&r);
    assert!(html.contains("Not published yet"), "{html}");
    for href in site::sheet_paths() {
        assert!(html.contains(&format!("href=\"{href}\"")), "{html}");
    }
    assert!(
        header(&r, "content-security-policy")
            .is_some_and(|v| v.starts_with(b"default-src 'none'; script-src 'none'"))
    );
    let r = c.serve(get("/p/supersafe/feed.json"));
    assert_eq!(r.status.as_u16(), 403);
    assert_eq!(body(&r), r#"{"code":"refused","rule":"ADR-021"}"#);
}

/// SA-09 amendment: a path under `/p/` that no route matches answers the
/// web adapter's route refusal to a script, and goes to the programme's
/// public home when a browser asks. Before activation every slug's home
/// answers its "not published yet" page, so the browser goes there, as
/// the web adapter's router sends it.
#[test]
fn sa09_unknown_public_path_answers_as_the_web_adapter() {
    let c = cell();
    for path in [
        "/p/supersafe/nope",
        "/p/supersafe",
        "/p/supersafe/calls/1/x",
    ] {
        let r = c.serve(get(path));
        assert_eq!(r.status.as_u16(), 404, "{path}");
        assert_eq!(body(&r), r#"{"code":"not_found","rule":"route"}"#, "{path}");
        let r = c.serve(navigate(path));
        assert_eq!(r.status.as_u16(), 303, "{path}");
        assert_eq!(header(&r, "location"), Some(b"/p/supersafe/".as_slice()));
    }
    // A malformed slug names no public home: the browser goes home.
    let r = c.serve(navigate("/p/Bad/"));
    assert_eq!(r.status.as_u16(), 303);
    assert_eq!(header(&r, "location"), Some(b"/app/".as_slice()));
}

/// SA-09: home `/app/` answers a signed-in browser the styled "Page not
/// found" page with 404, the platform sheets and no script. Another
/// unknown path keeps its answers: 404 to a script, 303 home to a browser.
#[test]
fn sa09_home_answers_the_styled_not_found_page() {
    let c = cell();
    let session = c.admin_session().unwrap();
    for req in [get("/app/"), navigate("/app/")] {
        let r = c.serve(req.try_with_header("cookie", session.clone()).unwrap());
        assert_eq!(r.status.as_u16(), 404);
        let html = body(&r);
        assert!(html.contains("Page not found"), "{html}");
        assert!(!html.to_ascii_lowercase().contains("<script"), "{html}");
        for href in site::sheet_paths() {
            assert!(html.contains(&format!("href=\"{href}\"")), "{html}");
        }
    }
    let r = c.serve(get("/nowhere"));
    assert_eq!(r.status.as_u16(), 404);
    assert!(r.body.is_empty());
    let r = c.serve(navigate("/nowhere"));
    assert_eq!(r.status.as_u16(), 303);
    assert_eq!(header(&r, "location"), Some(b"/app/".as_slice()));
}

/// SA-09 rule 2: home sends a browser or script with no live session to
/// sign-in, including one whose cookie names no session.
#[test]
fn sa09_home_without_a_session_goes_to_sign_in() {
    let c = cell();
    let unknown = format!("__Host-fstp={}", "A".repeat(43)).into_bytes();
    for req in [
        get("/app/"),
        navigate("/app/"),
        navigate("/app/")
            .try_with_header("cookie", unknown)
            .unwrap(),
    ] {
        let r = c.serve(req);
        assert_eq!(r.status.as_u16(), 303);
        assert_eq!(header(&r, "location"), Some(b"/auth/login".as_slice()));
    }
    let r = c.serve(navigate("/"));
    assert_eq!(header(&r, "location"), Some(b"/app/".as_slice()));
}

/// ADR-024, exit audit item 7: a peer gets 120 public requests a minute,
/// across the routes and unknown `/p` paths. The next answers 429 as the
/// web adapter answers it. Another peer and the stylesheets are not
/// charged.
#[test]
fn adr024_public_routes_refuse_a_peer_over_its_budget() {
    let c = cell();
    let from = |b: u8| std::net::SocketAddr::from(([198, 51, 100, b], 5000));
    for i in 0..120 {
        let path = if i % 2 == 0 {
            "/p/supersafe/"
        } else {
            "/p/supersafe/nope"
        };
        let r = c.serve(get(path).with_peer_addr(from(1)));
        assert_ne!(r.status.as_u16(), 429, "request {i}");
    }
    for path in ["/p/supersafe/", "/p/supersafe/nope"] {
        let r = c.serve(get(path).with_peer_addr(from(1)));
        assert_eq!(r.status.as_u16(), 429, "{path}");
        assert_eq!(body(&r), r#"{"code":"rate_limited","rule":"rate"}"#);
    }
    let r = c.serve(get("/p/supersafe/").with_peer_addr(from(2)));
    assert_eq!(r.status.as_u16(), 403);
    let sheet = site::sheet_paths().next().unwrap();
    let r = c.serve(get(sheet).with_peer_addr(from(1)));
    assert_eq!(r.status.as_u16(), 200);
}
