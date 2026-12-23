//! The checks every route shares, in order, and the replies (design
//! sections 5.4 and 8.2, ADR-008).
//!
//! The front has matched the route already: an unlisted path got 404 and
//! another method 405. Then, before any handler:
//!
//! 1. A POST or DELETE carries exactly one `Origin` field, equal to the
//!    cell origin byte for byte (403). The vault origin `id.<host>` is
//!    same-site with the cell, so `SameSite=Strict` does not stop its
//!    requests. Only this check does.
//! 2. A POST carries exactly one `Content-Type` field, `application/json`
//!    (415). A plain HTML form or a no-preflight `fetch` cannot send it.
//! 3. The body is within the route's limit (413). A GET or DELETE takes
//!    no body.
//! 4. A route whose class needs a session reads the `__Host-fstp` cookie.
//!    A missing, doubled, malformed or foreign cookie, and a token with no
//!    live session row, get 401 (TH-05, B11).
//! 5. The handler decodes its body (400) and asks the gate (403 for a
//!    refusal, 401 for an ended session). Every session route reaches the
//!    gate before it reads or changes anything (TH-05).

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;

use fstp_auth::{EnabledMethods, SessionView};
use fstp_cell_core::CellRefusal;
use fstp_cell_core::CellState;
use fstp_cell_core::driver::ExecError;
use fstp_cell_core::gate::{self, Action, Admitted, Deny, LoginPolicy, ReadAction, StepUpView};
use fstp_cell_core::tenant::P71_DEFAULT_US;
use fstp_http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use fstp_json::{Object, Value};
use fstp_webauthn::RelyingParty;

use crate::http::body::{BodyRefusal, hex};
use crate::http::cookie::{CookieRefusal, read_session_cookie};
use crate::routes::{Access, Backend, BackendFault, Endpoint, Route, SessionRow};

/// The rule a refusal is logged under (R-NF-02: a rule reference, never
/// text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// ADR-007: the audit and erasure logs are for Auditors and tenant
    /// admins (G30).
    Adr007,
    /// ADR-008: `Origin`, JSON bodies, cookies.
    Adr008,
    /// I-18: a `minor` member in a request.
    I18,
    /// I-19 and B11: another cell's cookie, or another host.
    I19,
    /// I-77: a weak session of a management holder.
    I77,
    /// I-78: a high-risk action without a valid step-up.
    I78,
    /// TH-05: no session, or the gate refused the action.
    Th05,
    /// TH-26: a body over its limit or malformed.
    Th26,
    /// ADR-024: a rate limit.
    Adr024,
    /// The spec rule of a domain refusal.
    Spec(&'static str),
    /// The log class of an internal fault that answered 500. The reply
    /// never names it.
    Fault(&'static str),
}

impl Rule {
    /// The rule reference.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Rule::Adr007 => "ADR-007",
            Rule::Adr008 => "ADR-008",
            Rule::I18 => "I-18",
            Rule::I19 => "I-19",
            Rule::I77 => "I-77",
            Rule::I78 => "I-78",
            Rule::Th05 => "TH-05",
            Rule::Th26 => "TH-26",
            Rule::Adr024 => "ADR-024",
            Rule::Spec(s) | Rule::Fault(s) => s,
        }
    }
}

/// How a route answered, for its log event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The rule of a refusal, if the route refused under one.
    pub(crate) rule: Option<Rule>,
}

/// The cell configuration the routes read.
#[derive(Debug)]
pub(crate) struct CellCfg {
    /// The cell id.
    pub(crate) cell: [u8; 16],
    /// The cell origin, `https://<host>`.
    pub(crate) origin: String,
    /// The relying party: the exact cell host (I-20).
    pub(crate) rp: RelyingParty,
    /// The login methods the tenant enables (P-70).
    pub(crate) enabled: EnabledMethods,
    /// The compiled auth pages, when the front serves them.
    pub(crate) pages: Option<Arc<crate::http::pages::Pages>>,
    /// The organisation port of ADR-021, for a ledger with no tenant part
    /// (`crate::public::OrganisationPort`).
    pub(crate) organisation: crate::public::OrganisationPort,
    /// Test only (ADR-026 amendment of 2026-11-23): whether
    /// `POST /api/v1/commands` serves every command the gate admits. A
    /// production build has no such field, so its route serves break-glass
    /// approval only.
    #[cfg(feature = "wide-commands")]
    pub(crate) wide_commands: bool,
}

/// What a handler runs against.
pub(crate) struct Ctx<B> {
    /// The cell runtime.
    pub(crate) backend: Arc<B>,
    /// The configuration.
    pub(crate) cfg: CellCfg,
    /// The rate counters of the public routes (ADR-024).
    pub(crate) limits: crate::routes::limits::Limits,
    /// The live registration codes (ADR-008 "Registration code").
    pub(crate) codes: crate::routes::signup_code::CodeBook,
}

/// The caller of a session route: its session row and gate view.
#[derive(Clone, Debug)]
pub(crate) struct Caller {
    /// The session row.
    pub(crate) row: SessionRow,
    /// The session as the gate sees it.
    pub(crate) view: SessionView,
}

/// A handler's answer.
#[derive(Debug)]
pub(crate) struct Reply {
    status: StatusCode,
    body: Vec<u8>,
    content_type: &'static str,
    cookie: Option<HeaderValue>,
    location: Option<HeaderValue>,
    rule: Option<Rule>,
}

/// The media type of every JSON reply.
const JSON: &str = "application/json";

impl Reply {
    /// A JSON reply.
    pub(crate) fn json(status: StatusCode, value: &Value) -> Reply {
        Reply {
            status,
            body: value.to_compact().into_bytes(),
            content_type: JSON,
            cookie: None,
            location: None,
            rule: None,
        }
    }

    /// A reply with a fixed body of `content_type`.
    pub(crate) fn fixed(status: StatusCode, content_type: &'static str, body: &[u8]) -> Reply {
        Reply {
            status,
            body: body.to_vec(),
            content_type,
            cookie: None,
            location: None,
            rule: None,
        }
    }

    /// 303 to `location`, a same-origin path the caller built from a
    /// constant or a checked path token. A value the header grammar
    /// refuses gives 303 to home.
    pub(crate) fn see_other(location: &str) -> Reply {
        let location = HeaderValue::new(location)
            .or_else(|_| HeaderValue::new(HOME))
            .ok();
        Reply {
            location,
            ..Reply::fixed(StatusCode::SEE_OTHER, JSON, b"")
        }
    }

    /// A refusal: `{"error":"<code>"}` under `rule`.
    pub(crate) fn refuse(status: StatusCode, rule: Option<Rule>, code: &'static str) -> Reply {
        let mut o = Object::with_capacity(1);
        o.insert("error", Value::String(code.to_owned()));
        Reply {
            rule,
            ..Reply::json(status, &Value::Object(o))
        }
    }

    /// Whether the status is 2xx.
    pub(crate) fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// A route step that needs an API the sources do not offer yet. It
    /// fails closed with 501 and names no internals.
    pub(crate) fn not_built() -> Reply {
        Reply::refuse(StatusCode::NOT_IMPLEMENTED, None, "not_implemented")
    }

    /// The reply with a `Set-Cookie` field.
    pub(crate) fn with_cookie(mut self, cookie: HeaderValue) -> Reply {
        self.cookie = Some(cookie);
        self
    }

    fn into_response(self) -> (Response, Outcome) {
        let mut resp = Response::with_body(self.status, self.content_type, self.body);
        if let Some(c) = self.cookie
            && let Ok(name) = HeaderName::new("set-cookie")
        {
            resp.headers.append(name, c);
        }
        if let Some(l) = self.location
            && let Ok(name) = HeaderName::new("location")
        {
            resp.headers.insert(name, l);
        }
        (resp, Outcome { rule: self.rule })
    }
}

/// The reply of a backend fault: 503, nothing decided.
pub(crate) fn unavailable(_: BackendFault) -> Reply {
    Reply::refuse(StatusCode::SERVICE_UNAVAILABLE, None, "unavailable")
}

/// The reply of a body refusal: 400, or 413 for a body over its limit.
pub(crate) fn bad_body(r: BodyRefusal) -> Reply {
    match r {
        BodyRefusal::TooLarge => {
            Reply::refuse(StatusCode::CONTENT_TOO_LARGE, Some(Rule::Th26), "too_large")
        }
        BodyRefusal::MinorMember => Reply::refuse(StatusCode::BAD_REQUEST, Some(Rule::I18), "body"),
        _ => Reply::refuse(StatusCode::BAD_REQUEST, Some(Rule::Th26), "body"),
    }
}

/// The reply of a session refusal: 401.
fn no_session(rule: Rule) -> Reply {
    Reply::refuse(StatusCode::UNAUTHORIZED, Some(rule), "session")
}

/// The reply of a gate refusal.
pub(crate) fn denied(d: Deny) -> Reply {
    use Deny as D;
    match d {
        D::NoSession | D::SessionEnded => no_session(Rule::Th05),
        D::WeakSessionForRole => no_session(Rule::I77),
        D::StepUpRequired(_)
        | D::StepUpStale
        | D::StepUpMismatch
        | D::StepUpFromWeakMethod
        | D::MagicLinkSessionHighRisk => {
            Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::I78), "stepup")
        }
        D::EnrolPasskeyFirst => Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::I77), "passkey"),
        D::NotPermitted => Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Th05), "forbidden"),
        D::NotImplemented(_) => Reply::not_built(),
    }
}

/// The reply of a command the engine did not finish.
pub(crate) fn exec_failed(e: &ExecError) -> Reply {
    use fstp_domain::refusal::{RefusalReason, RuleRef};
    match e {
        ExecError::Refused(CellRefusal::Domain(r)) => {
            let status = match (r.rule, r.reason) {
                (RuleRef::OracleDown, _) | (_, RefusalReason::OracleUnavailable) => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                (RuleRef::StaleFacts, _) | (_, RefusalReason::IdReused) => StatusCode::CONFLICT,
                _ => StatusCode::FORBIDDEN,
            };
            let mut o = Object::with_capacity(2);
            o.insert("error", Value::String("refused".to_owned()));
            o.insert("reason", Value::String(format!("{:?}", r.reason)));
            if let Some(id) = r.rule.spec_id() {
                o.insert("rule", Value::String(id.to_owned()));
            }
            if let Some(detail) = r.detail {
                let mut v = Object::with_capacity(2);
                match detail {
                    // I-50 at save names both values as ADR-006 strings
                    // (Daniel's answer of 2026-10-31, M4 design section 15.0).
                    fstp_domain::RefusalDetail::CapAboveCeiling { p05, p58 } => {
                        v.insert("P-05", Value::String(p05.amount().to_string()));
                        v.insert("P-58", Value::String(p58.amount().to_string()));
                    }
                    fstp_domain::RefusalDetail::MinimumOpenPeriodUnreadable => {
                        v.insert("P-81", Value::String("unreadable".to_owned()));
                    }
                    fstp_domain::RefusalDetail::MinimumOpenPeriodBelowProfile => {
                        v.insert("P-81", Value::String("below_profile".to_owned()));
                    }
                }
                o.insert("values", Value::Object(v));
            }
            Reply {
                rule: r.rule.spec_id().map(Rule::Spec),
                ..Reply::json(status, &Value::Object(o))
            }
        }
        ExecError::VaultFault => Reply::refuse(StatusCode::SERVICE_UNAVAILABLE, None, "vault"),
        ExecError::Contended => Reply::refuse(StatusCode::CONFLICT, None, "contended"),
        ExecError::ReservedCommandId
        | ExecError::NotASystemCommandId
        | ExecError::CommandIdMismatch
        | ExecError::CommandIdTaken { .. } => {
            Reply::refuse(StatusCode::BAD_REQUEST, Some(Rule::Th26), "command_id")
        }
        ExecError::Refused(CellRefusal::NotImplemented(_)) | ExecError::NotImplemented(_) => {
            Reply::not_built()
        }
        ExecError::NoCommandId
        | ExecError::NotACommand
        | ExecError::Store(_)
        | ExecError::Fold(_)
        | ExecError::Unfoldable(_)
        | ExecError::Protocol => Reply::refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            fault_class(e).map(Rule::Fault),
            "internal",
        ),
    }
}

/// The log class of an execution fault that answers 500, or `None` for
/// any other error (R-NF-02).
pub(crate) fn fault_class(e: &ExecError) -> Option<&'static str> {
    use fstp_ledger::StoreError as S;
    Some(match e {
        ExecError::NoCommandId => "fault.no_command_id",
        ExecError::NotACommand => "fault.not_a_command",
        ExecError::Protocol => "fault.protocol",
        ExecError::Store(S::Unavailable) => "fault.store.unavailable",
        ExecError::Store(S::TimeOutOfRange) => "fault.store.time_out_of_range",
        ExecError::Store(S::Full) => "fault.store.full",
        ExecError::Store(S::EmptyBatch) => "fault.store.empty_batch",
        // `StoreError` is non-exhaustive: a later kind logs as a store fault.
        ExecError::Store(_) => "fault.store",
        ExecError::Fold(f) => fold_class(Folding::Stored, *f),
        ExecError::Unfoldable(f) => fold_class(Folding::Decided, *f),
        ExecError::ReservedCommandId
        | ExecError::NotASystemCommandId
        | ExecError::VaultFault
        | ExecError::Refused(_)
        | ExecError::CommandIdMismatch
        | ExecError::CommandIdTaken { .. }
        | ExecError::Contended
        | ExecError::NotImplemented(_) => return None,
    })
}

/// Whether folding failed on stored events or on the command's proposed
/// events.
#[derive(Clone, Copy)]
enum Folding {
    Stored,
    Decided,
}

/// The log class of a fold refusal. Each class fits the log encoder's
/// 32-byte limit, or the encoder drops the whole request line.
const fn fold_class(at: Folding, f: fstp_cell_core::FoldError) -> &'static str {
    use Folding::{Decided, Stored};
    use fstp_cell_core::FoldError::{Engine, NotImplemented};
    use fstp_domain::FoldError as D;
    match (at, f) {
        (Stored, NotImplemented(_)) => "fault.fold.not_implemented",
        (Stored, Engine(D::NotImplemented)) => "fault.fold.engine_missing",
        (Stored, Engine(D::UnknownEntity)) => "fault.fold.unknown_entity",
        (Stored, Engine(D::DuplicateId)) => "fault.fold.duplicate_id",
        (Stored, Engine(D::TimeBackwards)) => "fault.fold.time_backwards",
        (Stored, Engine(D::OutOfOrder)) => "fault.fold.out_of_order",
        (Stored, Engine(D::CorrectionTarget)) => "fault.fold.bad_correction",
        (Stored, Engine(D::SealedStage)) => "fault.fold.sealed_stage",
        (Stored, Engine(D::Inconsistent)) => "fault.fold.inconsistent",
        (Decided, NotImplemented(_)) => "fault.unfoldable.not_implemented",
        (Decided, Engine(D::NotImplemented)) => "fault.unfoldable.engine_missing",
        (Decided, Engine(D::UnknownEntity)) => "fault.unfoldable.unknown_entity",
        (Decided, Engine(D::DuplicateId)) => "fault.unfoldable.duplicate_id",
        (Decided, Engine(D::TimeBackwards)) => "fault.unfoldable.time_backwards",
        (Decided, Engine(D::OutOfOrder)) => "fault.unfoldable.out_of_order",
        (Decided, Engine(D::CorrectionTarget)) => "fault.unfoldable.bad_correction",
        (Decided, Engine(D::SealedStage)) => "fault.unfoldable.sealed_stage",
        (Decided, Engine(D::Inconsistent)) => "fault.unfoldable.inconsistent",
    }
}

/// Whether the request carries exactly one field `name` equal to `want`.
fn single_field_is(req: &Request, name: &str, want: &[u8]) -> bool {
    let mut values = req.headers.get_all(name);
    matches!((values.next(), values.next()), (Some(v), None) if v.as_bytes() == want)
}

/// Serves one matched route: the shared checks of the module
/// documentation, then its handler.
pub(crate) async fn serve_route<B: Backend>(
    ctx: &Ctx<B>,
    route: &'static Route,
    req: Request,
) -> (Response, Outcome) {
    shared_checks(ctx, route, req).await.into_response()
}

async fn shared_checks<B: Backend>(ctx: &Ctx<B>, route: &'static Route, req: Request) -> Reply {
    let (method, _, _) = route.parts();
    if matches!(route.access(), Access::Unserved | Access::Loopback) {
        return Reply::refuse(StatusCode::NOT_FOUND, None, "route");
    }
    if matches!(method, "POST" | "DELETE")
        && !single_field_is(&req, "origin", ctx.cfg.origin.as_bytes())
    {
        return Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Adr008), "origin");
    }
    if method == "POST" && !single_field_is(&req, "content-type", JSON.as_bytes()) {
        return Reply::refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Some(Rule::Adr008),
            "content_type",
        );
    }
    if req.body.len() > route.body_limit() {
        return Reply::refuse(StatusCode::CONTENT_TOO_LARGE, Some(Rule::Th26), "too_large");
    }
    if let Some(refused) = rate_limited(ctx, route.endpoint(), &req) {
        return refused;
    }
    let caller = if route.access().needs_session() {
        match caller(ctx, &req).await {
            Ok(c) => Some(c),
            Err(reply) => return reply,
        }
    } else {
        None
    };
    dispatch(ctx, route, &req, caller.as_ref()).await
}

/// ADR-024, issue 6 M8, H-21, TH-21: the per-peer limits of the public
/// auth routes. A refusal depends on the peer alone, so it tells nothing
/// about any address or account. The per-target limits sit in the
/// magic-link and recovery handlers, which hold the address.
///
/// Exit audit item 7: the public routes are limited per peer too
/// ([`public_rate_limited`]). The platform stylesheets are not: they are
/// static bytes, and a browser asks for both with every page.
fn rate_limited<B: Backend>(ctx: &Ctx<B>, endpoint: Endpoint, req: &Request) -> Option<Reply> {
    use crate::routes::limits::Peer;
    let peer = Peer::of(req.peer_addr());
    let now = ctx.backend.now().micros();
    let ok = match endpoint {
        Endpoint::PasskeyLoginOptions | Endpoint::PasskeyLogin => ctx.limits.login(peer, now),
        // ADR-008 "Registration code": code attempts per peer, beside the
        // limits per code and per address of the code book.
        Endpoint::SignupCode => ctx.limits.login(peer, now),
        Endpoint::PasskeyLink => ctx.limits.mail_peer(peer, now),
        Endpoint::MagicRequest | Endpoint::RecoveryRequest => ctx.limits.mail_peer(peer, now),
        // ADR-032: starts per peer and per cell, the rest per peer.
        Endpoint::DraftStart => ctx.limits.draft_start(peer, now),
        Endpoint::DraftOpen | Endpoint::DraftSave | Endpoint::DraftDiscard => {
            ctx.limits.draft_write(peer, now)
        }
        Endpoint::Public(_) => return public_rate_limited(ctx, req),
        _ => true,
    };
    (!ok).then(|| Reply::refuse(StatusCode::TOO_MANY_REQUESTS, Some(Rule::Adr024), "rate"))
}

/// The body of a public request refused by its rate limit, as the API
/// core refuses a call with no account (`fstp_api_core`, rule `rate`).
const PUBLIC_RATE: &[u8] = br#"{"code":"rate_limited","rule":"rate"}"#;

/// ADR-024, exit audit item 7: a request of a public route, or of a path
/// under `/p/` that no route matches, is charged to its peer in this
/// cell's counters (`crate::routes::limits::PUBLIC_PER_PEER`). A refusal
/// answers 429 as the web adapter answers it, and is logged under
/// ADR-024. It names no peer.
fn public_rate_limited<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Option<Reply> {
    let peer = crate::routes::limits::Peer::of(req.peer_addr());
    if ctx.limits.public(peer, ctx.backend.now().micros()) {
        return None;
    }
    Some(Reply {
        rule: Some(Rule::Adr024),
        ..Reply::fixed(StatusCode::TOO_MANY_REQUESTS, JSON, PUBLIC_RATE)
    })
}

/// Looks up the caller's session (step 4 of the module documentation).
async fn caller<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Result<Caller, Reply> {
    let cookie = match read_session_cookie(ctx.cfg.cell, &req.headers) {
        Ok(Some(c)) => c,
        Ok(None) => return Err(no_session(Rule::Th05)),
        Err(CookieRefusal::OtherCell) => return Err(no_session(Rule::I19)),
        Err(CookieRefusal::Ambiguous | CookieRefusal::Malformed) => {
            return Err(no_session(Rule::Adr008));
        }
    };
    let digest = fstp_crypto::sha256(&cookie.token().0);
    let row = ctx
        .backend
        .session(digest)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| no_session(Rule::Th05))?;
    // ADR-008, decided 2026-11-19: a session opened with a passkey that
    // was flagged suspect has ended. It is refused as a session that does
    // not exist, so the answer tells nothing of the flag. Sessions of the
    // account's other passkeys continue.
    if let Some(credential) = row.credential.as_deref() {
        let s = ctx.backend.state().await.map_err(unavailable)?;
        if s.auth().credential(credential).is_some_and(|c| c.suspect) {
            return Err(no_session(Rule::Th05));
        }
    }
    let view = row.view();
    Ok(Caller { row, view })
}

/// A route handler's future, on the heap.
type RouteFuture<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;

/// The handler of `route`, as a boxed future (issue 85).
///
/// This is a plain function, so its stack frame is gone before the
/// handler is first polled. As an `async fn` it held every handler's
/// future in one state, and a debug build reserved about 920 KiB of
/// worker stack for it on each poll, on top of the handler's own frames.
fn dispatch<'a, B: Backend>(
    ctx: &'a Ctx<B>,
    route: &'static Route,
    req: &'a Request,
    caller: Option<&'a Caller>,
) -> RouteFuture<'a> {
    use crate::routes::{api, auth, drafts};
    match (route.endpoint(), caller) {
        (Endpoint::InvitationOptions, _) => Box::pin(auth::invitation_options(ctx, req)),
        (Endpoint::InvitationRegister, _) => Box::pin(auth::invitation_register(ctx, req)),
        (Endpoint::PasskeyLoginOptions, _) => Box::pin(auth::login_options(ctx, req)),
        (Endpoint::PasskeyLogin, _) => Box::pin(auth::login(ctx, req)),
        (Endpoint::MagicRequest, _) => Box::pin(auth::magic_request(ctx, req)),
        (Endpoint::MagicConfirm, _) => Box::pin(ready(auth::magic_confirm(ctx))),
        (Endpoint::PageShell, _) => Box::pin(ready(auth::page_shell(ctx))),
        (Endpoint::PageAsset, _) => Box::pin(ready(auth::page_asset(ctx, req, ""))),
        (Endpoint::PageModule, _) => Box::pin(ready(auth::page_asset(ctx, req, "pages/"))),
        (Endpoint::MagicConsume, _) => Box::pin(auth::magic_consume(ctx, req)),
        (Endpoint::SignupOptions, _) => Box::pin(auth::signup_options(ctx, req)),
        (Endpoint::Signup, _) => Box::pin(auth::signup(ctx, req)),
        (Endpoint::SignupCode, _) => Box::pin(ready(auth::signup_code(ctx, req))),
        (Endpoint::PasskeyLink, Some(c)) => Box::pin(auth::passkey_link(ctx, req, c)),
        (Endpoint::RecoveryRequest, _) => Box::pin(auth::recovery_request(ctx, req)),
        (Endpoint::RecoveryEmail, _) => Box::pin(auth::recovery_email(ctx, req)),
        (Endpoint::RecoveryComplete, _) => Box::pin(auth::recovery_complete(ctx, req)),
        (Endpoint::StepUpOptions, Some(c)) => Box::pin(auth::stepup_options(ctx, req, c)),
        (Endpoint::StepUp, Some(c)) => Box::pin(auth::stepup(ctx, req, c)),
        (Endpoint::PasskeyOptions, Some(c)) => Box::pin(auth::passkey_options(ctx, req, c)),
        (Endpoint::PasskeyAdd, Some(c)) => Box::pin(auth::add_passkey(ctx, req, c)),
        (Endpoint::Sessions, Some(c)) => Box::pin(auth::sessions(ctx, c)),
        (Endpoint::EndSession, Some(c)) => Box::pin(auth::end_session(ctx, req, c)),
        (Endpoint::Devices, Some(c)) => Box::pin(auth::devices(ctx, c)),
        (Endpoint::RemoveDevice, Some(c)) => Box::pin(auth::remove_device(ctx, req, c)),
        (Endpoint::RecoveryApprove, Some(c)) => Box::pin(auth::approve_recovery(ctx, req, c)),
        (Endpoint::Commands, Some(c)) => Box::pin(api::commands(ctx, req, c)),
        (Endpoint::VaultTickets, Some(c)) => Box::pin(api::vault_tickets(ctx, req, c)),
        (Endpoint::Verifications, Some(c)) => Box::pin(api::verifications(ctx, req, c)),
        (Endpoint::VerificationPeople, Some(c)) => Box::pin(api::verification_people(ctx, c)),
        (Endpoint::AuditAnchors, Some(c)) => Box::pin(api::anchors(ctx, c)),
        (Endpoint::Erasures, Some(c)) => Box::pin(api::erasures(ctx, c)),
        (Endpoint::Public(op), _) => Box::pin(public(ctx, req, op)),
        (Endpoint::SiteSheet, _) => Box::pin(ready(site_sheet(req))),
        (Endpoint::DraftStart, _) => Box::pin(drafts::start(ctx, req)),
        (Endpoint::DraftOpen, _) => Box::pin(drafts::open(ctx, req)),
        (Endpoint::DraftSave, _) => Box::pin(drafts::save(ctx, req)),
        (Endpoint::DraftDiscard, _) => Box::pin(drafts::discard(ctx, req)),
        // A session route without a caller, the health route on the
        // tunnel, or an unserved route: never served.
        _ => Box::pin(ready(Reply::refuse(StatusCode::NOT_FOUND, None, "route"))),
    }
}

/// The state and an admitted action for the caller, through the gate
/// (design section 5.4). The step-up the request names is read from the
/// ledger's `StepUpGranted` record and its instant. A step-up the ledger
/// does not know is passed as none, so a high-risk action is refused.
/// On admission the session's last use is recorded.
pub(crate) async fn admit<B: Backend>(
    ctx: &Ctx<B>,
    caller: &Caller,
    action: Action,
    command_id: Option<[u8; 16]>,
    stepup: Option<[u8; 16]>,
) -> Result<(Arc<CellState>, Admitted), Reply> {
    let s = ctx.backend.state().await.map_err(unavailable)?;
    let now = ctx.backend.now();
    let view = match stepup {
        Some(id) => stepup_view(ctx, &s, id).await?,
        None => None,
    };
    let policy = LoginPolicy {
        stepup_freshness_us: P71_DEFAULT_US,
    };
    // The gate refuses a log read to anyone but an Auditor or a tenant
    // admin with `NotPermitted`. That refusal is logged under ADR-007.
    let log_read = matches!(
        action,
        Action::Read(ReadAction::ReadAudit | ReadAction::ReadErasureLog)
    );
    let admitted = match command_id {
        Some(id) => gate::admit_command(&s, &caller.view, action, id, view.as_ref(), now, &policy),
        None => gate::admit(&s, &caller.view, action, view.as_ref(), now, &policy),
    }
    .map_err(|d| match d {
        Deny::NotPermitted if log_read => {
            Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Adr007), "forbidden")
        }
        other => denied(other),
    })?;
    ctx.backend
        .touch_session(caller.row.id, now)
        .await
        .map_err(unavailable)?;
    Ok((s, admitted))
}

/// The step-up `id` as the gate sees it, read from the ledger's
/// `StepUpGranted` record and the backend's assertion instant. A step-up
/// the ledger does not know is `None`, so a high-risk action is refused.
pub(crate) async fn stepup_view<B: Backend>(
    ctx: &Ctx<B>,
    s: &CellState,
    id: [u8; 16],
) -> Result<Option<StepUpView>, Reply> {
    let Some(grant) = s.auth().stepup_grant(id) else {
        return Ok(None);
    };
    let asserted_at = ctx
        .backend
        .stepup_asserted_at(id)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable(BackendFault::Unavailable))?;
    Ok(Some(StepUpView {
        id,
        session: grant.session,
        action_digest: grant.action_digest,
        asserted_at,
        // The ledger grants a step-up only after a passkey assertion with
        // user verification (design section 8.4).
        strong: true,
        consumed: s.auth().consumed(id),
    }))
}

/// A fresh random array from the cell's random source.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], Reply> {
    fstp_crypto::random_array::<N>().map_err(|_| unavailable(BackendFault::Unavailable))
}

/// A JSON string of lowercase hexadecimal.
pub(crate) fn hex_value(b: &[u8]) -> Value {
    Value::String(hex(b))
}

/// A JSON string of a decimal integer.
pub(crate) fn decimal(n: impl std::fmt::Display) -> Value {
    Value::String(n.to_string())
}

/// Runs an admitted command and answers with the new head.
pub(crate) async fn run<B: Backend>(ctx: &Ctx<B>, admitted: Admitted) -> Reply {
    match ctx.backend.execute(admitted).await {
        Err(f) => unavailable(f),
        Ok(Err(e)) => exec_failed(&e),
        Ok(Ok(done)) => {
            let mut o = Object::with_capacity(2);
            o.insert("duplicate", Value::Bool(done.duplicate.is_some()));
            o.insert("head", decimal(done.head.raw()));
            Reply::json(StatusCode::OK, &Value::Object(o))
        }
    }
}

/// Whether the batch of `c` needs an input that only a route holds and
/// that `fstp_cell_core::decide` cannot take yet (`RouteInput`). Such a
/// command fails closed with 501 before it reaches the engine. Only the
/// test-only wide command route sends one (ADR-026 amendment of
/// 2026-11-23).
#[cfg(feature = "wide-commands")]
pub(crate) fn needs_route_input(c: &fstp_cell_core::CellCommand) -> bool {
    match c {
        fstp_cell_core::CellCommand::Auth(a) => !fstp_cell_core::route_inputs(a).is_empty(),
        _ => false,
    }
}

/// The media type of every HTML reply.
const HTML: &str = "text/html; charset=utf-8";

/// Home, where a browser goes for a page that does not exist (SA-09
/// amendment).
const HOME: &str = "/app/";

/// The body of a path under `/p/` that no route matches, as the web
/// adapter's public route decoder refuses it.
const NO_ROUTE: &[u8] = br#"{"code":"not_found","rule":"route"}"#;

/// One public operation (`crate::public`, I-87, R-PB-04, lanes
/// m4/cellpub and m4/pubtext). It reads no cookie and changes nothing:
/// the view comes from the engine head of this cell and its texts from
/// this cell's own public text class. As the web adapter answers:
///
/// - a page answers as HTML, with the platform stylesheets linked first
///   (`crate::http::site`), and the feed and the tools as JSON;
/// - a page before the organisation's activation answers the "not
///   published yet" page with the refusal's status (ADR-021);
/// - a browser page request that is malformed or not found goes to the
///   programme's public home, or home (SA-09 amendment).
async fn public<B: Backend>(ctx: &Ctx<B>, req: &Request, op: crate::public::PublicOp) -> Reply {
    use crate::http::site;
    use crate::public::{PublicAnswer, PublicOp, PublicRefusal};
    let state = match ctx.backend.state().await {
        Ok(s) => s,
        Err(e) => return unavailable(e),
    };
    let source = ctx.backend.public_texts();
    let read = public_read(ctx, state.engine(), source.as_ref());
    let slug = req.param("slug").unwrap_or_default();
    let answer = read.op(op, slug, req.param("call")).await;
    let status = |r: PublicRefusal| {
        StatusCode::from_u16(r.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let page = !matches!(
        op,
        PublicOp::Feed | PublicOp::OpenCalls | PublicOp::Deadlines | PublicOp::Eligibility
    );
    match answer {
        Ok(PublicAnswer::Page(html)) => {
            Reply::fixed(StatusCode::OK, HTML, site::public_page(&html).as_bytes())
        }
        Ok(PublicAnswer::Json(json)) => Reply::fixed(StatusCode::OK, JSON, json.as_bytes()),
        Err(PublicRefusal::BadRequest | PublicRefusal::NotFound)
            if fstp_http::is_page_navigation(req) =>
        {
            unknown_public_page(read, req.target.path()).await
        }
        Err(PublicRefusal::Setup) if page => Reply::fixed(
            status(PublicRefusal::Setup),
            HTML,
            site::not_published().as_bytes(),
        ),
        Err(r) => Reply::fixed(status(r), JSON, r.body().as_bytes()),
    }
}

/// The public read of this cell over `state` and `source` now.
fn public_read<'a, B: Backend>(
    ctx: &Ctx<B>,
    state: &'a fstp_engine::EngineState,
    source: &'a dyn crate::public::PublicTextSource,
) -> crate::public::PublicRead<'a> {
    crate::public::PublicRead {
        state,
        source,
        now: ctx.backend.now(),
        organisation: ctx.cfg.organisation,
    }
}

/// A browser page request for the public path `path` that does not exist
/// (SA-09 amendment, as `fstp_web`'s router answers it): 303 to the
/// public home `/p/{slug}/` of the programme the path names when the
/// cell serves it, and otherwise 303 to home.
async fn unknown_public_page(read: crate::public::PublicRead<'_>, path: &str) -> Reply {
    let slug = path.strip_prefix("/p/").and_then(|p| p.split('/').next());
    let home = match slug {
        Some(s) => read.home(s).await,
        None => None,
    };
    match home {
        Some(h) if h != path => Reply::see_other(&h),
        _ => Reply::see_other(HOME),
    }
}

/// `GET /app/assets/{file}`: a platform stylesheet of the public pages,
/// or 404 `{"code":"not_found"}` as the web adapter answers an unknown
/// asset (`crate::http::site`).
fn site_sheet(req: &Request) -> Reply {
    match crate::http::site::sheet(req.target.path()) {
        Some(css) => Reply::fixed(StatusCode::OK, crate::http::site::CSS, css),
        None => Reply::fixed(StatusCode::NOT_FOUND, JSON, br#"{"code":"not_found"}"#),
    }
}

/// Whether [`unrouted`] answers `path` as the public surface: a path
/// under `/p/` (M4 design section 3.10). The front gives that answer the
/// public header profile (R-PB-04). It refused every path that
/// percent-encodes an unreserved character first, so `/p/` has one
/// spelling here (ADR-026 amendment of 2026-11-23, M10 F-083).
pub(crate) fn unrouted_public(path: &str) -> bool {
    path.starts_with("/p/")
}

/// The answer to a path no route matches (lane m4/pubtext), as the web
/// adapter answers it:
///
/// - under `/p/`: a browser page request goes to the programme's public
///   home or home ([`unknown_public_page`]), and any other request gets
///   404 `{"code":"not_found","rule":"route"}`;
/// - home `/app/` itself, which this front serves no shell for yet: the
///   styled "Page not found" page with 404, which the SA-09 redirects
///   land on (`crate::http::site::not_found`);
/// - every other path: the router's empty 404, which the front turns into
///   303 to home for a browser page request.
pub(crate) async fn unrouted<B: Backend>(ctx: &Ctx<B>, req: &Request) -> (Response, Outcome) {
    let path = req.target.path();
    let get = req.method == fstp_http::Method::GET || req.method == fstp_http::Method::HEAD;
    let reply = if unrouted_public(path) {
        if let Some(refused) = public_rate_limited(ctx, req) {
            refused
        } else if get && fstp_http::is_page_navigation(req) {
            match ctx.backend.state().await {
                Ok(state) => {
                    let source = ctx.backend.public_texts();
                    unknown_public_page(public_read(ctx, state.engine(), source.as_ref()), path)
                        .await
                }
                Err(e) => unavailable(e),
            }
        } else {
            Reply::fixed(StatusCode::NOT_FOUND, JSON, NO_ROUTE)
        }
    } else if path == HOME && get {
        Reply::fixed(
            StatusCode::NOT_FOUND,
            HTML,
            crate::http::site::not_found().as_bytes(),
        )
    } else {
        return (Response::new(StatusCode::NOT_FOUND), Outcome { rule: None });
    };
    reply.into_response()
}

#[cfg(test)]
mod fault_tests {
    use super::*;
    use fstp_cell_core::FoldError;
    use fstp_ledger::StoreError;

    #[test]
    fn rnf02_internal_faults_log_their_class_and_reply_alike() {
        for (e, class) in [
            (
                ExecError::Store(StoreError::Unavailable),
                "fault.store.unavailable",
            ),
            (
                ExecError::Unfoldable(FoldError::Engine(fstp_domain::FoldError::Inconsistent)),
                "fault.unfoldable.inconsistent",
            ),
            (
                ExecError::Fold(FoldError::NotImplemented("op")),
                "fault.fold.not_implemented",
            ),
            (ExecError::Protocol, "fault.protocol"),
        ] {
            let r = exec_failed(&e);
            assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{e:?}");
            assert_eq!(r.rule, Some(Rule::Fault(class)), "{e:?}");
            assert_eq!(r.rule.map(Rule::as_str), Some(class));
            assert_eq!(r.body, br#"{"error":"internal"}"#, "{e:?}");
        }
        for e in [ExecError::VaultFault, ExecError::Contended] {
            assert_eq!(fault_class(&e), None, "{e:?}");
            assert_ne!(exec_failed(&e).status, StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    /// R-NF-02: every class an execution fault emits is the exact class
    /// listed here, and the log encoder accepts it. A refused class would
    /// drop the whole request line.
    #[test]
    fn rnf02_every_fault_class_is_exact_and_encodes() {
        use fstp_domain::FoldError as D;
        let fold_kinds = [
            (FoldError::NotImplemented("op"), "not_implemented"),
            (FoldError::Engine(D::NotImplemented), "engine_missing"),
            (FoldError::Engine(D::UnknownEntity), "unknown_entity"),
            (FoldError::Engine(D::DuplicateId), "duplicate_id"),
            (FoldError::Engine(D::TimeBackwards), "time_backwards"),
            (FoldError::Engine(D::OutOfOrder), "out_of_order"),
            (FoldError::Engine(D::CorrectionTarget), "bad_correction"),
            (FoldError::Engine(D::SealedStage), "sealed_stage"),
            (FoldError::Engine(D::Inconsistent), "inconsistent"),
        ];
        let mut cases: Vec<(ExecError, String)> = vec![
            (ExecError::NoCommandId, "fault.no_command_id".into()),
            (ExecError::NotACommand, "fault.not_a_command".into()),
            (ExecError::Protocol, "fault.protocol".into()),
            (
                ExecError::Store(StoreError::Unavailable),
                "fault.store.unavailable".into(),
            ),
            (
                ExecError::Store(StoreError::TimeOutOfRange),
                "fault.store.time_out_of_range".into(),
            ),
            (
                ExecError::Store(StoreError::Full),
                "fault.store.full".into(),
            ),
            (
                ExecError::Store(StoreError::EmptyBatch),
                "fault.store.empty_batch".into(),
            ),
        ];
        for (f, kind) in fold_kinds {
            cases.push((ExecError::Fold(f), format!("fault.fold.{kind}")));
            cases.push((ExecError::Unfoldable(f), format!("fault.unfoldable.{kind}")));
        }
        for (e, want) in &cases {
            let class = fault_class(e).unwrap_or_else(|| panic!("{e:?} has no class"));
            assert_eq!(class, want, "{e:?}");
            let line = fstp_obs::encode_log(&fstp_obs::LogEvent::Fault {
                method: fstp_obs::Method::Post,
                route: "/api/v1/{op}",
                class,
                status: 500,
                elapsed: std::time::Duration::from_micros(1),
            })
            .unwrap_or_else(|err| panic!("{class} does not encode: {err:?}"));
            assert!(line.contains(&format!("\"class\":\"{class}\"")), "{line}");
        }
    }
}
