//! R-NF-02: the log note of the web adapter's answers. The front logs the
//! route template and the rule a refusal names, never the path, so a
//! refused page or call can be named from the journal. These tests mount
//! `fstp_web::router` over an `ApiCore` of fake ports on the I-85 world,
//! where the lead holds a passkey session.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use fstp_api_core::port::{LoginMethod, api_core};
use fstp_api_testkit::fake::fixture::{LEAD, pending_world};
use fstp_api_testkit::fake::{FakePorts, port_seams};
use fstp_http::{LogNote, Parsed, Response, parse_request};
use fstp_web::{SESSION_COOKIE, WebConfig, WebRouter, limits, parse_origin_header};

/// The router, and the lead's session cookie value.
struct Cell {
    router: WebRouter,
    cookie: Vec<u8>,
}

fn cell(active: bool) -> Cell {
    let world = pending_world().unwrap_or_else(|e| panic!("the I-85 world: {e}"));
    let seams = port_seams().unwrap_or_else(|e| panic!("{e}"));
    let ports = FakePorts::new(&world, seams).unwrap_or_else(|e| panic!("{e}"));
    ports.tenant.set_organisation_active(active);
    let login = ports.sessions.login(LEAD, LoginMethod::Passkey);
    let core = Arc::new(api_core(ports));
    let origin =
        parse_origin_header(b"https://tenant.fstp.test").unwrap_or_else(|e| panic!("{e:?}"));
    let assets =
        fstp_web::AssetSet::from_files("main.js", &[("main.js", b"export {};\n".as_slice())])
            .unwrap_or_else(|e| panic!("{e:?}"));
    let router =
        fstp_web::router(core, WebConfig::new(origin, assets)).unwrap_or_else(|e| panic!("{e:?}"));
    Cell {
        router,
        cookie: login.cookie,
    }
}

fn get(c: &Cell, path: &str, signed_in: bool) -> Response {
    let mut raw = format!("GET {path} HTTP/1.1\r\nHost: tenant.fstp.test\r\n");
    if signed_in {
        raw.push_str(&format!(
            "Cookie: {SESSION_COOKIE}={}\r\n",
            String::from_utf8_lossy(&c.cookie)
        ));
    }
    raw.push_str("\r\n");
    let req = match parse_request(raw.as_bytes(), &limits()) {
        Ok(Parsed::Complete { message, .. }) => message,
        other => panic!("{path}: {other:?}"),
    };
    fstp_rt::future::block_on(c.router.serve(req))
}

fn note(route: Option<&'static str>, rule: Option<&'static str>) -> LogNote {
    LogNote { route, rule }
}

/// R-NF-02, ADR-021: a call the setup gate refuses logs its template and
/// the gate's rule, and the same call admitted logs no rule.
#[test]
fn r_nf_02_api_call_logs_its_template_and_refusal_rule() {
    let r = get(&cell(false), "/api/v1/me/roles", false);
    assert_eq!(r.status.as_u16(), 403);
    assert_eq!(r.log, note(Some("/api/v1/me/roles"), Some("ADR-021")));
    let r = get(&cell(true), "/api/v1/me/roles", true);
    assert_eq!(r.status.as_u16(), 200);
    assert_eq!(r.log, note(Some("/api/v1/me/roles"), None));
}

/// R-NF-02: a template names its parameters, never the ids of the path.
#[test]
fn r_nf_02_api_template_names_no_id() {
    let r = get(&cell(true), "/api/v1/calls/3", true);
    let route = r.log.route.unwrap_or_else(|| panic!("{r:?}"));
    assert!(route.starts_with("/api/v1/calls/{"), "{route}");
    assert!(!route.contains('3'), "{route}");
}

/// R-NF-02, SA-09: a page logs its pattern whatever the gate answers, and
/// a path no page has logs no route.
#[test]
fn r_nf_02_page_logs_its_pattern() {
    let c = cell(true);
    let r = get(&c, "/app/proposals/7", false);
    assert_eq!(r.status.as_u16(), 303);
    assert_eq!(r.log, note(Some("/app/proposals/{proposal}"), None));
    let r = get(&c, "/app/no-such-page", true);
    assert_eq!(r.log.route, None);
}

/// R-NF-02: a path no operation has logs no route, and its refusal rule
/// is the decoder's.
#[test]
fn r_nf_02_unknown_api_path_logs_no_route() {
    let r = get(&cell(true), "/api/v1/no-such-route", true);
    assert_eq!(r.status.as_u16(), 404);
    assert_eq!(r.log, note(None, Some("route")));
}
