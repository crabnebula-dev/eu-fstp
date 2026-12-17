//! R-SB-05 (issue 103): the public `proposal.submit` requires the
//! applicant declaration with its wording version, on the web page form,
//! on the command codec form and through MCP. A refused request changes
//! nothing: the proposal stays in DRAFT and can still be submitted. Every
//! account and text is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod mcp_support;

use fstp_api_core::Credential;
use fstp_api_core::OpResult;
use fstp_api_core::decode::{Method, decode_route};
use fstp_api_core::meta::Scope;
use fstp_api_testkit::fake::fixture::{AGENT, LEAD, PX};
use fstp_api_testkit::matrix::Observed;
use fstp_json::{Number, ToJson, Value};
use fstp_mcp::Surface;
use mcp_support::{McpCell, call, dec, list, listed_names, obj, observed};

/// The submission path of PX.
fn path() -> String {
    format!("/proposals/{}/submission", PX.raw())
}

/// The lead posts `body` to the submission route through the web.
fn post(c: &McpCell, body: &Value) -> Result<OpResult, fstp_api_core::ApiError> {
    let lead = c.login(LEAD);
    c.web(
        &lead,
        decode_route(Method::Post, &path(), body.to_compact().as_bytes()),
    )
}

/// The codec form of a submission, with `declaration` when given.
fn codec_form(declaration: Option<Value>) -> Value {
    let mut members = vec![
        (
            "ethics",
            obj(vec![
                ("issues_declared", Value::Bool(false)),
                ("text", Value::from("SYNTHETIC ETHICS TEXT")),
            ]),
        ),
        ("notice", Value::Number(Number::from(1u32))),
    ];
    if let Some(d) = declaration {
        members.push(("declaration", d));
    }
    obj(members)
}

/// The read of PX by its lead.
fn view(c: &McpCell) -> Value {
    let lead = c.login(LEAD);
    let r = c.web(
        &lead,
        decode_route(Method::Get, &format!("/proposals/{}", PX.raw()), b""),
    );
    let Ok(OpResult::Done { body, .. }) = r else {
        panic!("the proposal read: {r:?}");
    };
    body.to_json()
}

/// The proposal state PX reports to its lead.
fn state(c: &McpCell) -> String {
    view(c)
        .as_object()
        .and_then(|o| o.get("state"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// R-SB-05: the page form without `declaration_version` is refused, and
/// so is the codec form without `declaration`. PX stays in DRAFT. The page
/// form with the declaration then submits it.
#[test]
fn r_sb_05_web_submit_without_the_declaration_is_refused() {
    let c = McpCell::new();
    let page = obj(vec![
        ("ethics", Value::from("none")),
        ("notice_version", Value::from("1")),
    ]);
    let r = post(&c, &page);
    assert!(r.is_err(), "page form without the declaration: {r:?}");
    let r = post(&c, &codec_form(None));
    assert!(r.is_err(), "codec form without the declaration: {r:?}");
    assert_eq!(state(&c), "DRAFT", "a refused submission changed PX");

    let page = obj(vec![
        ("ethics", Value::from("none")),
        ("notice_version", Value::from("1")),
        ("declaration_version", Value::from("1")),
    ]);
    let r = post(&c, &page);
    assert!(r.is_ok(), "page form with the declaration: {r:?}");
    assert_eq!(state(&c), "SUBMITTED");
}

/// R-SB-05: the codec form with the declaration submits PX.
#[test]
fn r_sb_05_codec_submit_with_the_declaration_is_accepted() {
    let c = McpCell::new();
    let declaration = obj(vec![("wording", Value::Number(Number::from(1u32)))]);
    let r = post(&c, &codec_form(Some(declaration)));
    assert!(r.is_ok(), "codec form with the declaration: {r:?}");
    assert_eq!(state(&c), "SUBMITTED");
}

/// R-SB-05: the MCP tool `fstp_submit_proposal` without the declaration
/// is refused as a malformed request, and PX stays in DRAFT. The same
/// call with the declaration passes the request check.
#[test]
fn r_sb_05_mcp_submit_without_the_declaration_is_refused() {
    let c = McpCell::new();
    let token = c.token(LEAD, AGENT, [Scope::ProposalsRead, Scope::ProposalsBinding]);
    let mut args = codec_form(None);
    if let Value::Object(o) = &mut args {
        let _ = o.insert("proposal", dec(PX.raw()));
    }
    let r = call(
        &c.server(),
        Surface::Mcp,
        Credential::Bearer(token),
        "fstp_submit_proposal",
        &args,
    );
    assert_eq!(
        observed(&r),
        Ok(Observed::Refused(Some("request".to_owned()))),
        "MCP submission without the declaration: {r:?}"
    );
    assert_eq!(state(&c), "DRAFT");

    let token = c.token(LEAD, AGENT, [Scope::ProposalsRead, Scope::ProposalsBinding]);
    if let Value::Object(o) = &mut args {
        let _ = o.insert(
            "declaration",
            obj(vec![("wording", Value::Number(Number::from(1u32)))]),
        );
    }
    let r = call(
        &c.server(),
        Surface::Mcp,
        Credential::Bearer(token),
        "fstp_submit_proposal",
        &args,
    );
    let o = observed(&r);
    assert!(
        matches!(o, Ok(Observed::Completed | Observed::Pending)),
        "MCP submission with the declaration: {o:?} {}",
        r.as_ref().map(Value::to_compact).unwrap_or_default()
    );
}

/// R-SB-05: a wording version that names no text is refused on the page
/// form, the codec form and through MCP, and PX stays in DRAFT.
#[test]
fn r_sb_05_submit_with_an_unknown_wording_version_is_refused() {
    let c = McpCell::new();
    let page = obj(vec![
        ("ethics", Value::from("none")),
        ("notice_version", Value::from("1")),
        ("declaration_version", Value::from("2")),
    ]);
    let r = post(&c, &page);
    assert!(r.is_err(), "page form with version 2: {r:?}");
    for version in [0u32, 2, u32::MAX] {
        let declaration = obj(vec![("wording", Value::Number(Number::from(version)))]);
        let r = post(&c, &codec_form(Some(declaration)));
        assert!(r.is_err(), "codec form with version {version}: {r:?}");
    }

    let token = c.token(LEAD, AGENT, [Scope::ProposalsRead, Scope::ProposalsBinding]);
    let unknown = obj(vec![("wording", Value::Number(Number::from(2u32)))]);
    let mut args = codec_form(Some(unknown));
    if let Value::Object(o) = &mut args {
        let _ = o.insert("proposal", dec(PX.raw()));
    }
    let r = call(
        &c.server(),
        Surface::Mcp,
        Credential::Bearer(token),
        "fstp_submit_proposal",
        &args,
    );
    assert_eq!(
        observed(&r),
        Ok(Observed::Refused(Some("request".to_owned()))),
        "MCP submission with version 2: {r:?}"
    );
    assert_eq!(state(&c), "DRAFT");
}

/// R-SB-05, ADR-036 section 10: the read of a DRAFT sends the declaration
/// text with its version, and a submission naming that version is taken.
/// The read of the submitted proposal sends none.
#[test]
fn r_sb_05_the_draft_read_sends_the_text_the_submission_names() {
    let c = McpCell::new();
    let sent = view(&c);
    let declaration = sent
        .as_object()
        .and_then(|o| o.get("declaration"))
        .and_then(Value::as_object)
        .unwrap();
    let text = declaration.get("text").and_then(Value::as_str).unwrap();
    assert!(text.starts_with("Wording pending legal review."), "{text}");
    let version = declaration.get("version").cloned().unwrap();
    let r = post(&c, &codec_form(Some(obj(vec![("wording", version)]))));
    assert!(r.is_ok(), "the version the cell sent: {r:?}");
    assert_eq!(state(&c), "SUBMITTED");
    let after = view(&c);
    assert!(
        after
            .as_object()
            .is_some_and(|o| !o.contains_key("declaration"))
    );
}

/// R-SB-05: a page form that also carries a codec member names two
/// versions, so it is refused and PX stays in DRAFT.
#[test]
fn r_sb_05_submit_with_two_declarations_is_refused() {
    let c = McpCell::new();
    let number = |n: u32| Value::Number(Number::from(n));
    for extra in [
        ("declaration", obj(vec![("wording", number(2))])),
        ("notice", number(2)),
    ] {
        let name = extra.0;
        let page = obj(vec![
            ("ethics", Value::from("none")),
            ("notice_version", Value::from("1")),
            ("declaration_version", Value::from("1")),
            extra,
        ]);
        let r = post(&c, &page);
        assert!(r.is_err(), "page form that also names {name}: {r:?}");
        assert_eq!(state(&c), "DRAFT");
    }
}

/// R-SB-05: the listed tool names the declaration member and the tool that
/// gives its version, so an MCP client can find both.
#[test]
fn r_sb_05_the_mcp_tool_names_the_declaration_and_its_source() {
    let c = McpCell::new();
    let token = c.token(LEAD, AGENT, [Scope::ProposalsRead, Scope::ProposalsBinding]);
    let listed = list(&c.server(), Surface::Mcp, Credential::Bearer(token)).unwrap();
    let names = listed_names(&listed);
    assert!(names.iter().any(|n| n == "fstp_get_my_proposal"));
    let description = listed
        .as_object()
        .and_then(|o| o.get("tools"))
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(Value::as_object)
        .find(|t| t.get("name").and_then(Value::as_str) == Some("fstp_submit_proposal"))
        .and_then(|t| t.get("description"))
        .and_then(Value::as_str)
        .unwrap();
    for needed in ["declaration", "wording", "fstp_get_my_proposal"] {
        assert!(description.contains(needed), "{needed}: {description}");
    }
}
