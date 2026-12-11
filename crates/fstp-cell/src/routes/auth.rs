//! The `/auth` routes (I-77, I-78, R-LG-04, ADR-008, design sections 8.1
//! to 8.5 and 8.7).
//!
//! Body forms, a reading of this lane: every body is canonical JSON
//! ([`crate::http::body`]), and byte strings are lowercase hexadecimal, as
//! in the `fstp-auth` codecs. A page converts the browser's base64url
//! `toJSON()` members to hexadecimal, so the cell needs no base64url
//! parser. Option replies carry the WebAuthn JSON members that
//! `parseRequestOptionsFromJSON` reads, with base64url challenges.
//!
//! A verified step-up assertion commits `GrantStepUp` under its challenge
//! id, through `fstp_cell_core::gate::admit_verified_stepup`. An
//! invitation registration commits the first passkey, through
//! `fstp_cell_core::gate::admit_invitation_enrolment` (lane int5).
//!
//! Adding a passkey (`AddPasskey`): the step-up names the addition's
//! command id (`fstp_cell_core::add_passkey_digest`), and the options draw
//! a registration challenge bound to it (ADR-008 interim reading of lane
//! m3/cell-routes, section "Adding a passkey" below).
//!
//! Steps that need an API the sources do not offer yet fail closed with
//! 501 after every check that applies before them: self-registration
//! without a passkey (ADR-008 open point).
//!
//! Lane m3/login-m2http built the keyed login email index (design section
//! 4.2): a self-registration and an invitation that names an address make
//! it the account's login email, and the magic-link and recovery routes
//! look accounts up by it. The recovery routes run the email proof, the
//! operator ticket and the completion (section "Recovery" below).

use fstp_auth::ceremony::{
    InvitationProof, MagicLink, Registration, admit_magic_link, may_issue_magic_link,
    split_token_digest, token_digest, verify_new_passkey,
};
use fstp_auth::codec::Token;
use fstp_auth::session::{LoginRefusal, SessionLogin, may_end_session, verify_passkey_login};
use fstp_auth::stepup::{StepUpRequest, challenge as stepup_challenge};
use fstp_auth::{Method, SessionLifetimes, SessionView};
use fstp_cell_core::gate::{
    Action, HighRiskAction, ReadAction, RouteDeny, admit_invitation_enrolment,
    admit_self_registration, admit_verified_stepup, management_holders,
};
use fstp_cell_core::inputs::SessionRows;
use fstp_cell_core::{CellCommand, CellState};
use fstp_domain::id::AccountId;
use fstp_domain::time::Timestamp;
use fstp_http::{Request, StatusCode};
use fstp_json::{Array, Number, Object, Value};
use fstp_webauthn::{AssertionResponse, RegistrationResponse};

use crate::http::body::{self, BodyRefusal};
use crate::http::{decode_command_body, set_session_cookie};
use crate::routes::handle::{
    Caller, Ctx, Reply, Rule, admit, bad_body, decimal, denied, exec_failed, hex_value, random,
    run, stepup_view, unavailable,
};
use crate::routes::{
    AUTH_BODY_LIMIT, Backend, CEREMONY_BODY_LIMIT, ChallengePurpose, ChallengeRow, SessionRow,
    TokenKind, TokenRow,
};

/// How long a login or step-up challenge stays valid: 5 minutes.
/// Interim, pending Daniel: the design sets no challenge lifetime, so this
/// lane takes the P-71 default.
pub const CHALLENGE_US: i64 = fstp_cell_core::tenant::P71_DEFAULT_US;

/// How long a magic link stays valid: 15 minutes. Interim, pending Daniel
/// (ADR-008 open point "Unset lifetimes", `fstp_cell_core::lifetimes`).
pub const MAGIC_LINK_US: i64 = fstp_cell_core::lifetimes::MAGIC_LINK_US;

/// The WebAuthn `timeout` of an options reply, in milliseconds.
const TIMEOUT_MS: &str = "300000";

/// The longest client data JSON a body may carry.
const MAX_CLIENT_DATA: usize = 4096;
/// The longest authenticator data an assertion may carry.
const MAX_AUTH_DATA: usize = 1024;
/// The longest signature: RSA with a 4096-bit modulus.
const MAX_SIGNATURE: usize = 512;
/// The longest credential id (WebAuthn Level 2 section 5.8.3).
const MAX_CREDENTIAL: usize = fstp_auth::codec::MAX_CREDENTIAL_LEN;
/// The longest login email (RFC 5321 path limit).
const MAX_EMAIL: usize = 254;

/// Unpadded base64url of `bytes` (RFC 4648 section 5). An encoder only:
/// the cell parses no base64url.
pub(crate) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for chunk in bytes.chunks(3) {
        let b = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (b(0) << 16) | (b(1) << 8) | b(2);
        let chars = chunk.len().saturating_add(1);
        for k in 0..chars {
            let shift = 18usize.saturating_sub(k.saturating_mul(6));
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            if let Some(c) = ALPHABET.get(idx) {
                out.push(char::from(*c));
            }
        }
    }
    out
}

/// Whether `issued + lifetime_us >= now >= issued`. An overflow is false.
fn fresh(issued: Timestamp, now: Timestamp, lifetime_us: i64) -> bool {
    match now.micros().checked_sub(issued.micros()) {
        Some(age) => age >= 0 && age <= lifetime_us,
        None => false,
    }
}

/// Whether `a` holds a management role at `now` (design section 8.2):
/// a Drafting, Judging or Operations binding, or tenant admin.
pub(crate) fn holds(s: &CellState, a: AccountId, now: Timestamp) -> bool {
    s.tenant().is_admin(a) || management_holders(s, now).contains(&a)
}

/// The P-72 lifetimes of the tenant.
fn lifetimes(s: &CellState) -> SessionLifetimes {
    let p = s.tenant().policy();
    SessionLifetimes {
        idle_us: p.p72_idle_us(),
        absolute_us: p.p72_absolute_us(),
    }
}

/// A login refusal: 401, the same body for every cause.
fn login_refused(rule: Rule) -> Reply {
    Reply::refuse(StatusCode::UNAUTHORIZED, Some(rule), "login")
}

/// A step-up refusal: 403 under I-78.
fn stepup_refused() -> Reply {
    Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::I78), "stepup")
}

/// Decodes an empty schema: `{}`.
fn decode_empty_object(bytes: &[u8]) -> Result<(), BodyRefusal> {
    let o = body::object(bytes, AUTH_BODY_LIMIT)?;
    body::members(&o, &[], &[])
}

/// A passkey assertion body and the challenge it answers.
struct AssertionBody {
    challenge_id: [u8; 16],
    assertion: AssertionResponse,
}

/// The members of an assertion body.
const ASSERTION_MEMBERS: [&str; 5] = [
    "authenticator_data",
    "challenge_id",
    "client_data_json",
    "credential_id",
    "signature",
];

fn decode_assertion(bytes: &[u8]) -> Result<AssertionBody, BodyRefusal> {
    let o = body::object(bytes, AUTH_BODY_LIMIT)?;
    body::members(&o, &ASSERTION_MEMBERS, &[])?;
    Ok(AssertionBody {
        challenge_id: body::hex_member::<16>(&o, "challenge_id")?,
        assertion: AssertionResponse {
            credential_id: body::bytes_member(&o, "credential_id", MAX_CREDENTIAL)?,
            client_data_json: body::bytes_member(&o, "client_data_json", MAX_CLIENT_DATA)?,
            authenticator_data: body::bytes_member(&o, "authenticator_data", MAX_AUTH_DATA)?,
            signature: body::bytes_member(&o, "signature", MAX_SIGNATURE)?,
        },
    })
}

/// The WebAuthn request options of a challenge.
fn request_options<B>(ctx: &Ctx<B>, challenge: &[u8; 32], uv: &str, allow: &[Vec<u8>]) -> Value {
    let mut pk = Object::with_capacity(5);
    if !allow.is_empty() {
        let creds: Array = allow
            .iter()
            .map(|id| {
                let mut c = Object::with_capacity(2);
                c.insert("id", Value::String(base64url(id)));
                c.insert("type", Value::String("public-key".to_owned()));
                Value::Object(c)
            })
            .collect();
        pk.insert("allowCredentials", Value::Array(creds));
    }
    pk.insert("challenge", Value::String(base64url(challenge)));
    pk.insert("rpId", Value::String(ctx.cfg.rp.parts().0.to_owned()));
    if let Ok(n) = Number::from_lexeme(TIMEOUT_MS) {
        pk.insert("timeout", Value::Number(n));
    }
    pk.insert("userVerification", Value::String(uv.to_owned()));
    Value::Object(pk)
}

/// Opens a session for `account` and answers with its cookie.
async fn open_session<B: Backend>(
    ctx: &Ctx<B>,
    account: AccountId,
    method: Method,
    credential: Option<Vec<u8>>,
) -> Reply {
    let now = ctx.backend.now();
    open_session_at(ctx, account, method, credential, now).await
}

/// [`open_session`] with the start instant `started`.
async fn open_session_at<B: Backend>(
    ctx: &Ctx<B>,
    account: AccountId,
    method: Method,
    credential: Option<Vec<u8>>,
    started: Timestamp,
) -> Reply {
    let token = match random::<32>() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let id = match random::<16>() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let row = SessionRow {
        id,
        account,
        method,
        started,
        last_used: started,
        credential,
    };
    if let Err(f) = ctx
        .backend
        .open_session(fstp_crypto::sha256(&token), row)
        .await
    {
        return unavailable(f);
    }
    let mut o = Object::with_capacity(1);
    o.insert("session", hex_value(&id));
    Reply::json(StatusCode::OK, &Value::Object(o))
        .with_cookie(set_session_cookie(ctx.cfg.cell, &token))
}

/// `POST /auth/passkey/login/options` (Public): a single-use login
/// challenge. The body is `{}`.
pub(crate) async fn login_options<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    if let Err(r) = decode_empty_object(&req.body) {
        return bad_body(r);
    }
    let (id, nonce) = match (random::<16>(), random::<32>()) {
        (Ok(i), Ok(n)) => (i, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let row = ChallengeRow {
        id,
        purpose: ChallengePurpose::Login,
        session: None,
        action_digest: None,
        nonce,
        issued_at: ctx.backend.now(),
    };
    if let Err(f) = ctx.backend.put_challenge(row).await {
        return unavailable(f);
    }
    // UV is preferred here and required by the verifier for every
    // management holder (ADR-008 "User verification").
    let mut o = Object::with_capacity(2);
    o.insert("challenge_id", hex_value(&id));
    o.insert("public_key", request_options(ctx, &nonce, "preferred", &[]));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// Records `CredentialSuspect` for `credential` of `account` (ADR-008
/// "Sign counts", issue 6 L10). The cell issues `MarkCredentialSuspect` as
/// the system task `LoginVerifier`. A refusal, such as a credential that is
/// suspect already, and a fault are not shown: the caller refuses the login
/// or step-up as it did before. The record holds the account and the
/// credential id only, never a client address.
async fn record_suspect<B: Backend>(ctx: &Ctx<B>, account: AccountId, credential: &[u8]) {
    let Ok(suffix) = random::<8>() else {
        return;
    };
    let Ok(s) = ctx.backend.state().await else {
        return;
    };
    let action = Action::Command(CellCommand::Auth(
        fstp_auth::AuthCommand::MarkCredentialSuspect {
            account,
            credential: credential.to_vec(),
        },
    ));
    let Ok(admitted) = fstp_cell_core::gate::admit_system(
        &s,
        action,
        fstp_cell_core::SystemTask::LoginVerifier,
        fstp_cell_core::system_command_id(suffix),
        ctx.backend.now(),
    ) else {
        return;
    };
    // R-LG-04: the batch ends the sessions this passkey opened. Without
    // the rows the flag still records (`fstp_cell_core::decide`).
    let admitted = match ctx.backend.sessions_of(account).await {
        Ok(rows) => admitted.with_sessions(session_rows(&rows)),
        Err(_) => admitted,
    };
    let _ = ctx.backend.execute(admitted).await;
}

/// `POST /auth/passkey/login` (Public, I-77): verifies the assertion over
/// the login challenge and opens a passkey session.
pub(crate) async fn login<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let b = match decode_assertion(&req.body) {
        Ok(b) => b,
        Err(r) => return bad_body(r),
    };
    let now = ctx.backend.now();
    // Read first and take only a login challenge, so a step-up challenge
    // id sent here is never burnt (design section 4.2).
    match ctx.backend.challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if row.purpose == ChallengePurpose::Login => {}
        Ok(_) => return login_refused(Rule::Adr008),
    }
    let row = match ctx.backend.take_challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(row)) => row,
    };
    if row.purpose != ChallengePurpose::Login || !fresh(row.issued_at, now, CHALLENGE_US) {
        return login_refused(Rule::Adr008);
    }
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let credential = b.assertion.credential_id.clone();
    let count = match ctx.backend.sign_count(credential.clone()).await {
        Ok(c) => c,
        Err(f) => return unavailable(f),
    };
    let Some((account, stored)) = s.auth().stored_credential(&credential, count) else {
        return login_refused(Rule::Adr008);
    };
    let holdings = holds(&s, account, now);
    let ok = match verify_passkey_login(
        holdings,
        &s.tenant().policy().enabled_methods(&ctx.cfg.enabled),
        &b.assertion,
        &stored,
        &ctx.cfg.rp,
        row.nonce,
    ) {
        Ok(ok) => ok,
        Err(LoginRefusal::Method(_) | LoginRefusal::NoUserVerification) => {
            return login_refused(Rule::I77);
        }
        // ADR-008 "Sign counts", issue 6 L10: a signed regression records
        // `CredentialSuspect` as the cell's own system task, and the login
        // is refused as for any other assertion failure.
        Err(LoginRefusal::CredentialSuspect) => {
            record_suspect(ctx, account, &credential).await;
            return login_refused(Rule::Adr008);
        }
        Err(LoginRefusal::Assertion(_)) => {
            return login_refused(Rule::Adr008);
        }
    };
    if let Err(f) = ctx
        .backend
        .set_sign_count(credential.clone(), ok.sign_count)
        .await
    {
        return unavailable(f);
    }
    open_session(ctx, account, Method::Passkey, Some(credential)).await
}

/// The one reply of `POST /auth/magic/request`, whether or not the
/// account exists (ADR-008 "Magic links").
fn magic_accepted() -> Reply {
    let mut o = Object::with_capacity(1);
    o.insert("status", Value::String("accepted".to_owned()));
    Reply::json(StatusCode::ACCEPTED, &Value::Object(o))
}

/// `POST /auth/magic/request` (Public): `{"email":...}`. A Receiving-only
/// account of a tenant that enables magic links gets a link through the
/// outbox. Every request gets the same reply, so the reply tells nothing
/// about which emails hold accounts. A fault after the account lookup is
/// not shown either.
///
/// L12, issue 6: the work is uniform too. A known and an unknown address
/// run the same steps in the same order ([`issue_magic_link`]): read the
/// state, draw a token, store a token row, hand the link on. An unknown
/// address, or a refusal by the rules, runs the decoy of each storing
/// step ([`Backend::magic_link_decoy`]), which does the read side of the
/// step and writes nothing. No early return skips a costly step.
///
/// ADR-024, M8: the per-peer limit sits in the dispatcher. The per-target
/// limit sits here. It is charged for every address, known or not, and a
/// request over it gets the same reply and runs no step, so the answer
/// tells nothing about the account.
pub(crate) async fn magic_request<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let email = match decode_email(&req.body) {
        Ok(e) => e,
        Err(r) => return bad_body(r),
    };
    let within = ctx.limits.mail_target(
        crate::routes::limits::target_digest(&email),
        ctx.backend.now().micros(),
    );
    let account = match ctx.backend.login_account(email).await {
        Ok(a) => a,
        Err(f) => return unavailable(f),
    };
    if within {
        // Errors on this path are not shown (uniform reply).
        let _ = issue_magic_link(ctx, account).await;
    }
    magic_accepted()
}

fn decode_email(bytes: &[u8]) -> Result<String, BodyRefusal> {
    let o = body::object(bytes, AUTH_BODY_LIMIT)?;
    body::members(&o, &["email"], &[])?;
    let email = body::string(&o, "email")?;
    if email.is_empty() || email.len() > MAX_EMAIL || !email.contains('@') {
        return Err(BodyRefusal::Member("email"));
    }
    Ok(email.to_owned())
}

/// Issues and sends a magic link to `account` if it exists and the rule
/// allows it. Every case runs the same four steps (L12): state, token,
/// token row, send. A case that issues nothing runs the decoys.
async fn issue_magic_link<B: Backend>(ctx: &Ctx<B>, account: Option<AccountId>) -> Result<(), ()> {
    let state = ctx.backend.state().await;
    let now = ctx.backend.now();
    // ADR-026 record of lane L12: the first admin's login email, recorded
    // before its enrolment, opens no session. Only both token halves enrol
    // it (Q35). The rule still runs, so the steps stay uniform.
    let allowed = match (&state, account) {
        (Ok(s), Some(a)) => {
            may_issue_magic_link(
                holds(s, a, now),
                &s.tenant().policy().enabled_methods(&ctx.cfg.enabled),
            )
            .is_ok()
                && !s.first_admin_unenrolled(a)
        }
        // The rule still runs for an unknown address, with no holdings.
        (Ok(s), None) => {
            let _ = may_issue_magic_link(
                false,
                &s.tenant().policy().enabled_methods(&ctx.cfg.enabled),
            );
            false
        }
        (Err(_), _) => false,
    };
    let token = random::<32>();
    match (account, allowed, token) {
        (Some(account), true, Ok(token)) => {
            let row = TokenRow {
                digest: fstp_crypto::sha256(&token),
                kind: TokenKind::MagicLink,
                account,
                issued_at: now,
            };
            ctx.backend.put_token(row).await.map_err(|_| ())?;
            ctx.backend
                .send_magic_link(account, token)
                .await
                .map_err(|_| ())
        }
        (_, _, token) => {
            let token = token.unwrap_or([0u8; 32]);
            let _ = ctx.backend.magic_link_decoy(token, 0).await;
            let _ = ctx.backend.magic_link_decoy(token, 1).await;
            Err(())
        }
    }
}

/// The confirm page of `GET /auth/magic` when the front serves no compiled
/// pages: a fixed document with no user text and no script. The token
/// stays in the URL, which is never logged, and `Referrer-Policy:
/// no-referrer` keeps it from other sites.
const MAGIC_PAGE: &[u8] = b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title></title></head><body><main id=\"fstp-magic\"></main></body></html>";

/// `GET /auth/magic` (Public): the confirm page. With compiled pages it
/// is their shell, on which `web/src/auth/pages/magic.ts` mounts (design
/// section 11.2). Only `POST /auth/magic/consume` starts a session.
pub(crate) fn magic_confirm<B>(ctx: &Ctx<B>) -> Reply {
    let page = ctx.cfg.pages.as_ref().map_or(MAGIC_PAGE, |p| p.shell());
    Reply::fixed(StatusCode::OK, crate::http::pages::HTML, page)
}

/// A page route of `crate::routes::page_table` (Public, design section
/// 11.2): the shell of the compiled pages. A front without pages
/// registers no page route, so the 404 here is never reached through it.
pub(crate) fn page_shell<B>(ctx: &Ctx<B>) -> Reply {
    match ctx.cfg.pages.as_ref() {
        Some(p) => Reply::fixed(StatusCode::OK, crate::http::pages::HTML, p.shell()),
        None => Reply::refuse(StatusCode::NOT_FOUND, None, "route"),
    }
}

/// An asset route of `crate::routes::page_table` (Public, design section
/// 11.2): the loaded asset `<prefix><file>`, by name only. A name that
/// no loaded asset has gets 404.
pub(crate) fn page_asset<B>(ctx: &Ctx<B>, req: &Request, prefix: &str) -> Reply {
    let asset = ctx.cfg.pages.as_ref().and_then(|p| {
        req.param("file")
            .and_then(|f| p.asset(&format!("{prefix}{f}")))
    });
    match asset {
        Some(a) => Reply::fixed(StatusCode::OK, a.content_type, &a.body),
        None => Reply::refuse(StatusCode::NOT_FOUND, None, "route"),
    }
}

/// `POST /auth/magic/consume` (Public): `{"token":...}`. The token is
/// taken at most once, the holdings are read again, and a magic-link
/// session opens (I-77, ADR-008).
pub(crate) async fn magic_consume<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let token = match decode_token(&req.body) {
        Ok(t) => t,
        Err(r) => return bad_body(r),
    };
    let digest = fstp_crypto::sha256(&token);
    let row = match ctx.backend.take_token(digest, TokenKind::MagicLink).await {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(r)) => r,
    };
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let now = ctx.backend.now();
    let link = MagicLink {
        account: row.account,
        token_digest: row.digest,
        issued_at: row.issued_at,
        consumed: false,
    };
    let holdings = holds(&s, row.account, now);
    if admit_magic_link(
        holdings,
        &s.tenant().policy().enabled_methods(&ctx.cfg.enabled),
        &link,
        &Token(token),
        now,
        MAGIC_LINK_US,
    )
    .is_err()
    {
        let rule = if holdings { Rule::I77 } else { Rule::Adr008 };
        return login_refused(rule);
    }
    open_session(ctx, row.account, Method::MagicLink, None).await
}

fn decode_token(bytes: &[u8]) -> Result<[u8; 32], BodyRefusal> {
    let o = body::object(bytes, AUTH_BODY_LIMIT)?;
    body::members(&o, &["token"], &[])?;
    body::hex_member::<32>(&o, "token")
}

// ---------------------------------------------------------------------------
// The invitation ceremony (design section 8.3 item 1, G10, Q35).

/// The longest attestation object a registration may carry: the CBOR
/// limit of `fstp-webauthn` (ADR-008 "Constants").
const MAX_ATTESTATION: usize = 64 * 1024;

/// The WebAuthn algorithms a new passkey may use (ADR-008, design section
/// 8.1): EdDSA, ES256 and RS256, in the cell's order of preference.
const ALGORITHMS: [&str; 3] = ["-8", "-7", "-257"];

/// The invitation proof in the `{token}` path parameter: 64 lowercase
/// hexadecimal digits for one token, or 128 for the two halves of a split
/// first-admin token, first half first (design section 8.3, Q35, a
/// reading of lane W3b).
fn invitation_proof(req: &Request) -> Result<InvitationProof, Reply> {
    let refuse = || bad_body(BodyRefusal::Member("token"));
    let p = req.param("token").ok_or_else(refuse)?;
    match p.len() {
        64 => body::hex_array::<32>(p)
            .map(|t| InvitationProof::Token(Token(t)))
            .ok_or_else(refuse),
        128 => {
            let (a, b) = p.split_at_checked(64).ok_or_else(refuse)?;
            match (body::hex_array::<32>(a), body::hex_array::<32>(b)) {
                (Some(a), Some(b)) => Ok(InvitationProof::Halves(Token(a), Token(b))),
                _ => Err(refuse()),
            }
        }
        _ => Err(refuse()),
    }
}

/// The digest an invitation stores for `proof`.
fn proof_digest(proof: &InvitationProof) -> [u8; 32] {
    match proof {
        InvitationProof::Token(t) => token_digest(t),
        InvitationProof::Halves(a, b) => split_token_digest(a, b),
    }
}

/// The WebAuthn creation options of a registration challenge, with the
/// members `parseCreationOptionsFromJSON` reads. The credential is
/// discoverable, since the passkey login names no credential.
///
/// User verification is required for every invitation (ADR-008 "User
/// verification"). A split token is the first admin's, and a single
/// token may be a self-hosted first admin's or a holder's. The options
/// call cannot tell which, since it never looks the invitation up. So it
/// asks for UV always, and an authenticator never skips UV only to be
/// refused at enrolment once its challenge is spent. Interim, pending
/// The enrolment applies the rule of the invitation
/// (`fstp_cell_core::gate::admit_invitation_enrolment`).
fn creation_options<B>(
    ctx: &Ctx<B>,
    challenge: &[u8; 32],
    user: &[u8; 16],
    uv_required: bool,
) -> Value {
    let uv = if uv_required { "required" } else { "preferred" };
    let host = ctx.cfg.rp.parts().0.to_owned();
    let mut selection = Object::with_capacity(2);
    selection.insert("residentKey", Value::String("required".to_owned()));
    selection.insert("userVerification", Value::String(uv.to_owned()));
    let params: Array = ALGORITHMS
        .iter()
        .filter_map(|alg| Number::from_lexeme(alg).ok())
        .map(|n| {
            let mut p = Object::with_capacity(2);
            p.insert("alg", Value::Number(n));
            p.insert("type", Value::String("public-key".to_owned()));
            Value::Object(p)
        })
        .collect();
    let mut rp = Object::with_capacity(2);
    rp.insert("id", Value::String(host.clone()));
    rp.insert("name", Value::String(host.clone()));
    // The cell knows no name of the invitee, so the passkey is named
    // after the cell host. The handle is random and the cell never reads
    // it: a login names the credential by its id.
    let mut u = Object::with_capacity(3);
    u.insert("displayName", Value::String(host.clone()));
    u.insert("id", Value::String(base64url(user)));
    u.insert("name", Value::String(host));
    let mut pk = Object::with_capacity(8);
    pk.insert("attestation", Value::String("none".to_owned()));
    pk.insert("authenticatorSelection", Value::Object(selection));
    pk.insert("challenge", Value::String(base64url(challenge)));
    pk.insert("pubKeyCredParams", Value::Array(params));
    pk.insert("rp", Value::Object(rp));
    if let Ok(n) = Number::from_lexeme(TIMEOUT_MS) {
        pk.insert("timeout", Value::Number(n));
    }
    pk.insert("user", Value::Object(u));
    Value::Object(pk)
}

/// `POST /auth/invitations/{token}/register/options` (Ceremony, design
/// section 8.3): `{}`. It answers `{challenge_id, public_key}` with the
/// creation options of a single-use registration challenge, bound to the
/// digest of the invitation proof in the path. The relying party is the
/// exact cell host (I-20).
///
/// The reply is the same whether or not an invitation holds that digest,
/// so the options call tells nothing about which tokens are live. The
/// register call checks the invitation.
pub(crate) async fn invitation_options<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let proof = match invitation_proof(req) {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = decode_empty_object(&req.body) {
        return bad_body(r);
    }
    let (id, nonce, user) = match (random::<16>(), random::<32>(), random::<16>()) {
        (Ok(i), Ok(n), Ok(u)) => (i, n, u),
        (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
    };
    let row = ChallengeRow {
        id,
        purpose: ChallengePurpose::Registration,
        session: None,
        action_digest: Some(proof_digest(&proof)),
        nonce,
        issued_at: ctx.backend.now(),
    };
    if let Err(f) = ctx.backend.put_challenge(row).await {
        return unavailable(f);
    }
    let mut o = Object::with_capacity(2);
    o.insert("challenge_id", hex_value(&id));
    o.insert("public_key", creation_options(ctx, &nonce, &user, true));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// A registration body: the browser's response and the challenge it
/// answers.
struct RegistrationBody {
    challenge_id: [u8; 16],
    response: RegistrationResponse,
}

/// Decodes `{attestation_object, challenge_id, client_data_json}` with an
/// optional `credential_id`, each in lowercase hexadecimal. The slice of
/// lane W3b sends the three members, and the `web/src/auth` pages add the
/// fourth from `rawId`. The attested data names the credential id, so
/// the fourth member is checked for its form only. Interim, pending the
/// lead: design section 8.3 fixes no body.
fn decode_registration(bytes: &[u8]) -> Result<RegistrationBody, BodyRefusal> {
    let o = body::object(bytes, CEREMONY_BODY_LIMIT)?;
    body::members(
        &o,
        &["attestation_object", "challenge_id", "client_data_json"],
        &["credential_id"],
    )?;
    if o.get("credential_id").is_some() {
        body::bytes_member(&o, "credential_id", MAX_CREDENTIAL)?;
    }
    Ok(RegistrationBody {
        challenge_id: body::hex_member::<16>(&o, "challenge_id")?,
        response: RegistrationResponse {
            client_data_json: body::bytes_member(&o, "client_data_json", MAX_CLIENT_DATA)?,
            attestation_object: body::bytes_member(&o, "attestation_object", MAX_ATTESTATION)?,
        },
    })
}

/// `POST /auth/invitations/{token}/register` (Ceremony, design section
/// 8.3, G10, Q35): enrols a first passkey through the invitation that the
/// token or the two halves in the path prove.
///
/// In order: the path and the body decode (400). The challenge is a
/// registration challenge issued for this proof, and the route takes it
/// once (401, the same reply for every cause). The registration must
/// answer that challenge on the cell origin, for the cell's relying party
/// (`fstp_webauthn::verify_registration`, 401 otherwise). A split proof
/// is the first admin's, so its registration needs UV here (401
/// otherwise). A single token is checked without the UV rule, which
/// depends on its invitation.
///
/// Then `fstp_cell_core::gate::admit_invitation_enrolment` finds the
/// invitation of the proof and admits it (`fstp_auth::ceremony::admit_invitation`),
/// and verifies the passkey again with the UV rule of the invitation and
/// a fresh credential id. Any refusal there is 401, the same reply for
/// every cause, with the challenge spent. The batch records
/// `InvitationConsumed`, `CredentialRegistered` and, for the first admin,
/// `FirstAdminEnrolled` and the tenant admin grant. The reply names the
/// new head, as a command reply does.
pub(crate) async fn invitation_register<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let proof = match invitation_proof(req) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let b = match decode_registration(&req.body) {
        Ok(b) => b,
        Err(r) => return bad_body(r),
    };
    let digest = proof_digest(&proof);
    let bound = |row: &ChallengeRow| {
        row.purpose == ChallengePurpose::Registration
            && row
                .action_digest
                .is_some_and(|d| fstp_crypto::constant_time_eq(&d, &digest))
    };
    // Read first and take only a registration challenge of this proof, so
    // a request never burns a login, step-up or other ceremony challenge.
    match ctx.backend.challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => {}
        Ok(_) => return login_refused(Rule::Adr008),
    }
    let row = match ctx.backend.take_challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => row,
        Ok(_) => return login_refused(Rule::Adr008),
    };
    if !fresh(row.issued_at, ctx.backend.now(), CHALLENGE_US) {
        return login_refused(Rule::Adr008);
    }
    let registration = Registration {
        response: &b.response,
        rp: &ctx.cfg.rp,
        challenge: row.nonce,
    };
    // Only the first admin's invitation is drawn as two halves (Q35), so
    // a split proof enrols a management passkey, which needs UV (ADR-008
    // "User verification"). A single token is checked again with the rule
    // of its invitation by the admission below (holdings or first admin).
    let uv_required = matches!(proof, InvitationProof::Halves(..));
    if verify_new_passkey(&registration, uv_required).is_err() {
        return login_refused(Rule::Adr008);
    }
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let command_id = match random::<16>() {
        Ok(id) => id,
        Err(r) => return r,
    };
    let now = ctx.backend.now();
    let invited = s
        .auth()
        .invitation_by_digest(&digest)
        .map(|(_, i)| i.account);
    match admit_invitation_enrolment(&s, &proof, &registration, command_id, now) {
        Ok(admitted) => {
            let reply = run(ctx, admitted).await;
            // The address the invitation named becomes the login email
            // through the keyed index (design section 4.2). A fault there
            // leaves the enrolled account without one.
            if reply.is_success()
                && let Some(account) = invited
            {
                let _ = ctx.backend.bind_invitation_email(digest, account).await;
            }
            reply
        }
        Err(RouteDeny::Gate(d)) => denied(d),
        Err(_) => login_refused(Rule::Adr008),
    }
}

// ---------------------------------------------------------------------------
// Self-registration (design section 8.3 ceremony 2, lane F-CYCLE3).
//
// Body forms, as `web/src/auth/pages/signup.ts` sends them:
//
// 1. `POST /auth/signup/options {email}` draws the new account id and a
//    single-use proof token, stores the token's digest with the account
//    (`auth.token`, kind `SignupProof`), keeps the address for the
//    account (`Backend::note_signup_email`), and sends the token to the
//    address through the cell's proof mail port (`crate::mail`). The reply
//    is 202 and the same for every address, so it never tells which
//    addresses hold accounts.
// 2. `POST /auth/signup/options {token}` answers `{challenge_id,
//    public_key}` with the creation options of a registration challenge
//    bound to the token's digest. It never looks the token up, so the
//    reply tells nothing about which tokens are live.
// 3. `POST /auth/signup {attestation_object, challenge_id,
//    client_data_json, token}` takes the challenge and then the token,
//    each once, and enrols the account and its first passkey through
//    `fstp_cell_core::gate::admit_self_registration`. The proven address
//    becomes the login email through the keyed index (lane
//    m3/login-m2http). It opens a passkey session for the new account.
//
// Decided by Daniel on 2026-11-22, "Email only, passkey optional"
// (ADR-032, ADR-008): the passkey members are optional. A body with the
// token alone creates the account with no passkey where the tenant offers
// magic links, and opens a magic-link session (`signup_email_only`).
// I-77 is unchanged: such an account holds Receiving roles only.

/// The one reply of `POST /auth/signup/options {email}`.
fn signup_sent() -> Reply {
    let mut o = Object::with_capacity(1);
    o.insert("status", Value::String("accepted".to_owned()));
    Reply::json(StatusCode::ACCEPTED, &Value::Object(o))
}

/// A signup options body: an email address or a proof token.
enum SignupOptions {
    Email(String),
    Token([u8; 32]),
}

fn decode_signup_options(bytes: &[u8]) -> Result<SignupOptions, BodyRefusal> {
    let o = body::object(bytes, AUTH_BODY_LIMIT)?;
    if o.get("token").is_some() {
        body::members(&o, &["token"], &[])?;
        return body::hex_member::<32>(&o, "token").map(SignupOptions::Token);
    }
    decode_email(bytes).map(SignupOptions::Email)
}

/// `POST /auth/signup/options` (Ceremony, Receiving accounts only, design
/// section 8.3 ceremony 2): the email proof, or the creation options of
/// the proven ceremony (section comment above).
pub(crate) async fn signup_options<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    match decode_signup_options(&req.body) {
        Err(r) => bad_body(r),
        Ok(SignupOptions::Email(email)) => send_signup_proof(ctx, email).await,
        Ok(SignupOptions::Token(token)) => {
            let (id, nonce, user) = match (random::<16>(), random::<32>(), random::<16>()) {
                (Ok(i), Ok(n), Ok(u)) => (i, n, u),
                (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
            };
            let row = ChallengeRow {
                id,
                purpose: ChallengePurpose::Signup,
                session: None,
                action_digest: Some(fstp_crypto::sha256(&token)),
                nonce,
                issued_at: ctx.backend.now(),
            };
            if let Err(f) = ctx.backend.put_challenge(row).await {
                return unavailable(f);
            }
            let mut o = Object::with_capacity(2);
            o.insert("challenge_id", hex_value(&id));
            o.insert("public_key", creation_options(ctx, &nonce, &user, false));
            Reply::json(StatusCode::OK, &Value::Object(o))
        }
    }
}

/// Draws the new account and the proof token, stores the token's digest
/// and sends the token. A fault of the store or of the mail port is 503,
/// which tells nothing about the address either.
async fn send_signup_proof<B: Backend>(ctx: &Ctx<B>, email: String) -> Reply {
    // ADR-024, ADR-008 "Registration code": a sign-up request is charged
    // to the per-address mail limit, as magic links and recovery are. A
    // request over it gets the same reply and sends nothing.
    let address = crate::routes::limits::target_digest(&email);
    if !ctx.limits.mail_target(address, ctx.backend.now().micros()) {
        return signup_sent();
    }
    let (token, raw) = match (random::<32>(), random::<16>()) {
        (Ok(t), Ok(a)) => (t, a),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let row = TokenRow {
        digest: fstp_crypto::sha256(&token),
        kind: TokenKind::SignupProof,
        account: AccountId::from_raw(u128::from_be_bytes(raw)),
        issued_at: ctx.backend.now(),
    };
    let account = row.account;
    if let Err(f) = ctx.backend.put_token(row).await {
        return unavailable(f);
    }
    if let Err(f) = ctx.backend.note_signup_email(account, email.clone()).await {
        return unavailable(f);
    }
    if let Err(f) = ctx.backend.send_signup_proof(email, token).await {
        return unavailable(f);
    }
    // The email carries the code of this proof beside its link.
    ctx.codes.issue(address, token, ctx.backend.now().micros());
    signup_sent()
}

/// `POST /auth/signup/code {code, email}` (Ceremony, Daniel 2026-11-22,
/// ADR-008 "Registration code"): the typed code of the registration
/// email answers its proof token, once, so the page goes on as the link
/// does. A wrong, expired, used or unknown code, and an address over its
/// attempts, all get 401 `code`, so the answer tells nothing about the
/// address (`crate::routes::signup_code`).
pub(crate) fn signup_code<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let (email, code) = match crate::routes::signup_code::decode_signup_code(&req.body) {
        Ok(v) => v,
        Err(r) => return bad_body(r),
    };
    let address = crate::routes::limits::target_digest(&email);
    match ctx.codes.redeem(address, &code, ctx.backend.now().micros()) {
        Some(token) => {
            let mut o = Object::with_capacity(1);
            o.insert("token", hex_value(&token));
            Reply::json(StatusCode::OK, &Value::Object(o))
        }
        None => Reply::refuse(StatusCode::UNAUTHORIZED, Some(Rule::Adr008), "code"),
    }
}

/// `POST /auth/passkey-link {}` (Session, Daniel 2026-11-22, ADR-008
/// "Later passkey"): the session's own account, signed up by email
/// only, asks for a passkey. The route opens a recovery case for the
/// account, the existing ceremony "email link, then create passkey"
/// (`EmailThenPasskey`, `authentication.md` "First passkey"), and sends a
/// fresh link to its login email. Opening the link lets the person create
/// a passkey on the recovery page. An account that holds a passkey gets
/// 409 `passkey` and nothing is opened, since a completed recovery
/// revokes every earlier credential. The reply is 202 otherwise.
pub(crate) async fn passkey_link<B: Backend>(
    ctx: &Ctx<B>,
    req: &Request,
    caller: &Caller,
) -> Reply {
    if let Err(r) = decode_empty_object(&req.body) {
        return bad_body(r);
    }
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let account = caller.view.account;
    if !own_credentials(&s, account).is_empty() {
        return Reply::refuse(StatusCode::CONFLICT, Some(Rule::Adr008), "passkey");
    }
    // ADR-024: the per-address mail limit, keyed by the account.
    let key = fstp_crypto::sha256(&account.raw().to_be_bytes());
    if ctx.limits.mail_target(key, ctx.backend.now().micros()) {
        // Errors are not shown: the reply is the same as for a sent link.
        let _ = open_recovery(ctx, Some(account)).await;
    }
    magic_accepted()
}

/// A signup body: the proof token and, when a passkey is enrolled, the
/// registration and the challenge it answers.
struct SignupBody {
    token: [u8; 32],
    registration: Option<RegistrationBody>,
}

fn decode_signup(bytes: &[u8]) -> Result<SignupBody, BodyRefusal> {
    let o = body::object(bytes, CEREMONY_BODY_LIMIT)?;
    body::members(
        &o,
        &["token"],
        &[
            "attestation_object",
            "challenge_id",
            "client_data_json",
            "credential_id",
        ],
    )?;
    let token = body::hex_member::<32>(&o, "token")?;
    let passkey = ["attestation_object", "challenge_id", "client_data_json"];
    let given = passkey.iter().filter(|m| o.get(m).is_some()).count();
    let registration = match given {
        0 if o.get("credential_id").is_none() => None,
        3 => {
            if o.get("credential_id").is_some() {
                body::bytes_member(&o, "credential_id", MAX_CREDENTIAL)?;
            }
            Some(RegistrationBody {
                challenge_id: body::hex_member::<16>(&o, "challenge_id")?,
                response: RegistrationResponse {
                    client_data_json: body::bytes_member(&o, "client_data_json", MAX_CLIENT_DATA)?,
                    attestation_object: body::bytes_member(
                        &o,
                        "attestation_object",
                        MAX_ATTESTATION,
                    )?,
                },
            })
        }
        _ => return Err(BodyRefusal::Member("attestation_object")),
    };
    Ok(SignupBody {
        token,
        registration,
    })
}

/// `POST /auth/signup` (Ceremony, Receiving accounts only, design section
/// 8.3 ceremony 2): creates the account the email proof names, with its
/// first passkey, and opens a passkey session.
///
/// In order: the body decodes (400). Without passkey members the route
/// registers by email only (`signup_email_only`). The challenge is a
/// signup challenge bound to the token's digest, and the route takes it
/// once (401, the same reply for every cause). The registration must
/// answer it on the cell origin for the cell's relying party (401). Only
/// then is the proof token taken, once and within
/// `fstp_cell_core::lifetimes::SIGNUP_PROOF_US`, so a failed passkey
/// leaves the proof for a retry (401). The gate then admits the
/// enrolment, and the batch records `CredentialRegistered` for the new
/// account.
pub(crate) async fn signup<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let b = match decode_signup(&req.body) {
        Ok(b) => b,
        Err(r) => return bad_body(r),
    };
    let Some(reg) = b.registration else {
        return signup_email_only(ctx, b.token).await;
    };
    let digest = fstp_crypto::sha256(&b.token);
    let bound = |row: &ChallengeRow| {
        row.purpose == ChallengePurpose::Signup
            && row
                .action_digest
                .is_some_and(|d| fstp_crypto::constant_time_eq(&d, &digest))
    };
    match ctx.backend.challenge(reg.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => {}
        Ok(_) => return login_refused(Rule::Adr008),
    }
    let row = match ctx.backend.take_challenge(reg.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => row,
        Ok(_) => return login_refused(Rule::Adr008),
    };
    let now = ctx.backend.now();
    if !fresh(row.issued_at, now, CHALLENGE_US) {
        return login_refused(Rule::Adr008);
    }
    let registration = Registration {
        response: &reg.response,
        rp: &ctx.cfg.rp,
        challenge: row.nonce,
    };
    if verify_new_passkey(&registration, false).is_err() {
        return login_refused(Rule::Adr008);
    }
    let proof = match ctx.backend.take_token(digest, TokenKind::SignupProof).await {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(p)) => p,
    };
    if !fresh(
        proof.issued_at,
        now,
        fstp_cell_core::lifetimes::SIGNUP_PROOF_US,
    ) {
        return login_refused(Rule::Adr008);
    }
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let command_id = match random::<16>() {
        Ok(id) => id,
        Err(r) => return r,
    };
    let admitted = match admit_self_registration(&s, proof.account, &registration, command_id, now)
    {
        Ok(a) => a,
        Err(RouteDeny::Gate(d)) => return denied(d),
        Err(_) => return login_refused(Rule::Adr008),
    };
    let credential = match admitted.action() {
        Action::Command(CellCommand::Tenant(
            fstp_cell_core::tenant::TenantCommand::EnrolBySelfRegistration { credential, .. },
        )) => credential.clone(),
        _ => return Reply::refuse(StatusCode::INTERNAL_SERVER_ERROR, None, "internal"),
    };
    match ctx.backend.execute(admitted).await {
        Err(f) => unavailable(f),
        Ok(Err(e)) => exec_failed(&e),
        Ok(Ok(_)) => {
            // The proven address becomes the login email through the
            // keyed index (design section 4.2). An address that is another
            // account's login email already stays with that account, and
            // this one signs in by passkey only. Interim, pending Daniel.
            let _ = ctx.backend.bind_signup_email(proof.account).await;
            open_session(ctx, proof.account, Method::Passkey, Some(credential)).await
        }
    }
}

/// `POST /auth/signup {token}` with no passkey members (Daniel,
/// 2026-11-22: "Email only, passkey optional", ADR-032, ADR-008): creates
/// the Receiving account the email proof names, with no passkey, and opens
/// a magic-link session. The account submits with it (R-LG-01,
/// `authentication.md`: magic-link sessions draft and submit) and is
/// offered a passkey later.
///
/// In order: the tenant must offer magic links (P-70), checked before the
/// proof is spent, else 403 `passkey` under ADR-008, so the person can
/// still finish with a passkey. Then the proof token is taken, once and
/// within its lifetime (401). The gate admits `RegisterBySelfRegistration`
/// only for a new account holding no role outside Receiving (I-77).
async fn signup_email_only<B: Backend>(ctx: &Ctx<B>, token: [u8; 32]) -> Reply {
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let enabled = s.tenant().policy().enabled_methods(&ctx.cfg.enabled);
    if !enabled.offers(Method::MagicLink) {
        return Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Adr008), "passkey");
    }
    let digest = fstp_crypto::sha256(&token);
    let proof = match ctx.backend.take_token(digest, TokenKind::SignupProof).await {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(p)) => p,
    };
    let now = ctx.backend.now();
    if !fresh(
        proof.issued_at,
        now,
        fstp_cell_core::lifetimes::SIGNUP_PROOF_US,
    ) {
        return login_refused(Rule::Adr008);
    }
    let command_id = match random::<16>() {
        Ok(id) => id,
        Err(r) => return r,
    };
    let admitted = match fstp_cell_core::gate::admit_email_registration(
        &s,
        proof.account,
        &enabled,
        command_id,
        now,
    ) {
        Ok(a) => a,
        Err(RouteDeny::Gate(d)) => return denied(d),
        Err(_) => return login_refused(Rule::Adr008),
    };
    match ctx.backend.execute(admitted).await {
        Err(f) => unavailable(f),
        Ok(Err(e)) => exec_failed(&e),
        Ok(Ok(_)) => {
            // The proven address becomes the login email, so magic links
            // reach the account (design section 4.2).
            let _ = ctx.backend.bind_signup_email(proof.account).await;
            open_session(ctx, proof.account, Method::MagicLink, None).await
        }
    }
}

/// The session's own live credentials.
fn own_credentials(s: &CellState, a: AccountId) -> Vec<Vec<u8>> {
    s.auth().live_credentials(a)
}

/// `POST /auth/stepup/options` (Session, design section 8.4):
/// `{command, command_id}`. It answers with a challenge bound to this
/// session and to `SHA-256(canonical(command) || command_id)`. Adding a
/// passkey names the route action `{type: "AddPasskey"}`, and its digest
/// is `fstp_cell_core::add_passkey_digest(command_id)` (section "Adding
/// a passkey" below).
pub(crate) async fn stepup_options<B: Backend>(
    ctx: &Ctx<B>,
    req: &Request,
    caller: &Caller,
) -> Reply {
    match decode_add_passkey_stepup(&req.body) {
        Some(Ok(id)) => {
            return stepup_for(ctx, caller, fstp_cell_core::add_passkey_digest(id)).await;
        }
        Some(Err(e)) => return bad_body(e),
        None => {}
    }
    let r = match decode_command_body(&req.body) {
        Ok(r) => r,
        Err(e) => return bad_body(e),
    };
    if r.stepup.is_some() {
        return bad_body(BodyRefusal::Member("stepup"));
    }
    let Some(command) = r.command.map(|c| *c) else {
        return bad_body(BodyRefusal::Member("command"));
    };
    // `RegisterCredential` is `AddPasskey`, whose step-up names the route
    // action only (`fstp_cell_core::add_passkey_digest`). A step-up over
    // the command itself would admit nothing.
    if matches!(
        command,
        CellCommand::Auth(fstp_auth::AuthCommand::RegisterCredential { .. })
    ) {
        return bad_body(BodyRefusal::Member("command"));
    }
    if !caller.view.method.phishing_resistant() {
        return stepup_refused();
    }
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    match HighRiskAction::of(&Action::Command(command.clone())) {
        Ok(Some(_)) => {}
        Ok(None) => return bad_body(BodyRefusal::Member("command")),
        Err(d) => return denied(d),
    }
    let Some(digest) = fstp_cell_core::try_action_digest(&command, r.command_id) else {
        return bad_body(BodyRefusal::Command);
    };
    stepup_challenge_reply(ctx, &s, caller, digest).await
}

/// The step-up options of a route action with the action digest `digest`:
/// a phishing-resistant session the gate admits gets a step-up challenge.
async fn stepup_for<B: Backend>(ctx: &Ctx<B>, caller: &Caller, digest: [u8; 32]) -> Reply {
    if !caller.view.method.phishing_resistant() {
        return stepup_refused();
    }
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    stepup_challenge_reply(ctx, &s, caller, digest).await
}

/// `POST /auth/stepup` (Session, I-78): verifies a passkey assertion with
/// UV over the session's step-up challenge, then issues `GrantStepUp`,
/// which records `StepUpGranted` (design section 8.4).
///
/// The command id of `GrantStepUp` is the challenge id. So one challenge
/// grants at most one step-up: a replayed assertion runs under the same
/// command id, and the store answers it as a duplicate of the first
/// grant, never as a second grant (ADR-007). The route reads the
/// challenge and never deletes it.
///
/// The gate verifies the assertion itself and admits the grant through
/// `fstp_cell_core::gate::admit_verified_stepup` ([`grant_stepup`]).
pub(crate) async fn stepup<B: Backend>(ctx: &Ctx<B>, req: &Request, caller: &Caller) -> Reply {
    let b = match decode_assertion(&req.body) {
        Ok(b) => b,
        Err(r) => return bad_body(r),
    };
    if !caller.view.method.phishing_resistant() {
        return stepup_refused();
    }
    let now = ctx.backend.now();
    // The route only reads the challenge. Its purpose and session are
    // checked before anything else, and nothing here consumes it: the
    // `auth_log.stepup_consumed` row ends it (design section 4.2).
    let row = match ctx.backend.challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(None) => return stepup_refused(),
        Ok(Some(row)) => row,
    };
    let (Some(session), Some(digest)) = (row.session, row.action_digest) else {
        return stepup_refused();
    };
    if row.purpose != ChallengePurpose::StepUp
        || session != caller.row.id
        || !fresh(row.issued_at, now, CHALLENGE_US)
    {
        return stepup_refused();
    }
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let credential = b.assertion.credential_id.clone();
    let count = match ctx.backend.sign_count(credential.clone()).await {
        Ok(c) => c,
        Err(f) => return unavailable(f),
    };
    let request = StepUpRequest {
        id: row.id,
        cell: ctx.cfg.cell,
        action_digest: digest,
        nonce: row.nonce,
        rp: ctx.cfg.rp.clone(),
    };
    grant_stepup(ctx, &s, caller, &request, &b.assertion, count, now).await
}

/// Commits `GrantStepUp` for the step-up assertion `assertion` over the
/// challenge of `request`, through the gate's route admission
/// `fstp_cell_core::gate::admit_verified_stepup` (design section 8.4,
/// I-78). The gate verifies the assertion with UV, and the credential's
/// ownership by the session's account, from the ledger and the stored
/// sign count `count`.
///
/// The command runs under the challenge id as its command id, so one
/// challenge grants at most one step-up: a replayed assertion runs under
/// the same command id, and the store answers it as a duplicate of the
/// first grant, never as a second grant (ADR-007). The step-up id is that
/// challenge id too (`fstp_cell_core::stepup_id`), so the action request
/// names it.
///
/// A gate refusal of the session answers through `denied`, and a refusal
/// of the step-up itself is 403 under I-78. A regressed sign count records
/// `CredentialSuspect`, as at login ([`record_suspect`]), and is refused as
/// before. An admission that names another command
/// id, session or digest than this route asked for is refused with 500,
/// before the engine. The new sign count is stored before the commit.
#[allow(
    clippy::too_many_arguments,
    reason = "the route context, the state, the caller, the challenge, the assertion, its sign count and the instant"
)]
async fn grant_stepup<B: Backend>(
    ctx: &Ctx<B>,
    s: &CellState,
    caller: &Caller,
    request: &StepUpRequest,
    assertion: &AssertionResponse,
    count: u32,
    now: Timestamp,
) -> Reply {
    let (admitted, granted) =
        match admit_verified_stepup(s, &caller.view, request, assertion, count, now) {
            Ok(x) => x,
            Err(RouteDeny::Gate(d)) => return denied(d),
            Err(RouteDeny::StepUp(fstp_auth::stepup::StepUpDeny::CredentialSuspect)) => {
                if let Some(owner) = s
                    .auth()
                    .credential(&assertion.credential_id)
                    .map(|c| c.account)
                {
                    record_suspect(ctx, owner, &assertion.credential_id).await;
                }
                return stepup_refused();
            }
            Err(_) => return stepup_refused(),
        };
    let names_this_grant = matches!(
        admitted.action(),
        Action::Command(CellCommand::Auth(fstp_auth::AuthCommand::GrantStepUp {
            session,
            action_digest,
        })) if *session == caller.row.id && *action_digest == request.action_digest
    );
    if admitted.command_id() != Some(request.id) || !names_this_grant {
        return Reply::refuse(StatusCode::INTERNAL_SERVER_ERROR, None, "internal");
    }
    if let Err(f) = ctx
        .backend
        .set_sign_count(
            assertion.credential_id.clone(),
            granted.assertion.sign_count,
        )
        .await
    {
        return unavailable(f);
    }
    run(ctx, admitted).await
}

// ---------------------------------------------------------------------------
// Adding a passkey (high risk `AddPasskey`, design sections 8.3 and 8.7).
//
// ADR-008 interim reading of lane m3/cell-routes: the step-up names the
// command id of the addition, not the new credential id, which no
// options call can know. Body forms, as `web/src/auth/pages/account.ts`
// sends them:
//
// 1. `POST /auth/stepup/options {command: {type: "AddPasskey"},
//    command_id}` binds the step-up to
//    `fstp_cell_core::add_passkey_digest(command_id)`, and
//    `POST /auth/stepup` grants it as for any other action.
// 2. `POST /auth/passkeys/options {command_id, stepup}` checks that
//    step-up through `fstp_cell_core::gate::admit_add_passkey_options`,
//    draws a registration challenge bound to the session and to the
//    digest (`ChallengePurpose::AddPasskey`), and answers
//    `{challenge_id, public_key}`.
// 3. `POST /auth/passkeys {attestation_object, challenge_id,
//    client_data_json, command_id, stepup}` takes that challenge once and
//    admits `RegisterCredential` through
//    `fstp_cell_core::gate::admit_add_passkey`, whose batch consumes the
//    step-up. So one step-up covers one registration.

/// The `type` of the route action a step-up names for adding a passkey.
pub(crate) const ADD_PASSKEY_ACTION: &str = "AddPasskey";

/// The command id of an `AddPasskey` step-up options body
/// `{command: {type: "AddPasskey"}, command_id}`. `None` when the body
/// names another command.
pub(crate) fn decode_add_passkey_stepup(bytes: &[u8]) -> Option<Result<[u8; 16], BodyRefusal>> {
    let o = body::object(bytes, AUTH_BODY_LIMIT).ok()?;
    let command = o.get("command")?.as_object()?;
    if command.get("type").and_then(Value::as_str) != Some(ADD_PASSKEY_ACTION) {
        return None;
    }
    let decoded = body::members(&o, &["command", "command_id"], &[])
        .and_then(|()| {
            body::members(command, &["type"], &[]).map_err(|_| BodyRefusal::Member("command"))
        })
        .and_then(|()| body::hex_member::<16>(&o, "command_id"));
    Some(decoded)
}

/// Whether `row` is a live `AddPasskey` challenge of session `session` at
/// `now`, bound to the step-up digest `digest`.
fn add_passkey_challenge(
    row: &ChallengeRow,
    session: [u8; 16],
    digest: &[u8; 32],
    now: Timestamp,
) -> bool {
    row.purpose == ChallengePurpose::AddPasskey
        && row.session == Some(session)
        && row
            .action_digest
            .is_some_and(|d| fstp_crypto::constant_time_eq(&d, digest))
        && fresh(row.issued_at, now, CHALLENGE_US)
}

/// Stores a step-up challenge for `digest` in the caller's session and
/// answers `{challenge_id, public_key}` (design section 8.4).
async fn stepup_challenge_reply<B: Backend>(
    ctx: &Ctx<B>,
    s: &CellState,
    caller: &Caller,
    digest: [u8; 32],
) -> Reply {
    let (id, nonce) = match (random::<16>(), random::<32>()) {
        (Ok(i), Ok(n)) => (i, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let row = ChallengeRow {
        id,
        purpose: ChallengePurpose::StepUp,
        session: Some(caller.row.id),
        action_digest: Some(digest),
        nonce,
        issued_at: ctx.backend.now(),
    };
    if let Err(f) = ctx.backend.put_challenge(row).await {
        return unavailable(f);
    }
    let challenge = stepup_challenge(ctx.cfg.cell, caller.row.id, digest, nonce);
    let allow = own_credentials(s, caller.view.account);
    let mut o = Object::with_capacity(2);
    o.insert("challenge_id", hex_value(&id));
    o.insert(
        "public_key",
        request_options(ctx, &challenge, "required", &allow),
    );
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// The login policy of the route admissions: the P-71 default, which the
/// gate shortens to the tenant's value.
const ROUTE_POLICY: fstp_cell_core::gate::LoginPolicy = fstp_cell_core::gate::LoginPolicy {
    stepup_freshness_us: fstp_cell_core::tenant::P71_DEFAULT_US,
};

/// `POST /auth/passkeys/options` (high risk `AddPasskey`, design section
/// 8.3): `{command_id, stepup}`. Under the granted step-up of the
/// addition (`fstp_cell_core::gate::admit_add_passkey_options`) it
/// answers `{challenge_id, public_key}` with the creation options of a
/// registration challenge bound to this session and to the step-up's
/// digest. A magic-link session never adds a passkey. User verification
/// is required for a management holder (ADR-008 "User verification").
pub(crate) async fn passkey_options<B: Backend>(
    ctx: &Ctx<B>,
    req: &Request,
    caller: &Caller,
) -> Reply {
    let r = match decode_command_body(&req.body) {
        Ok(r) => r,
        Err(e) => return bad_body(e),
    };
    if r.command.is_some() || r.email.is_some() {
        return bad_body(BodyRefusal::Member("command"));
    }
    let Some(stepup) = r.stepup else {
        return bad_body(BodyRefusal::Member("stepup"));
    };
    if !caller.view.method.phishing_resistant() {
        return stepup_refused();
    }
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let view = match stepup_view(ctx, &s, stepup).await {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    let now = ctx.backend.now();
    match fstp_cell_core::gate::admit_add_passkey_options(
        &s,
        &caller.view,
        r.command_id,
        view.as_ref(),
        now,
        &ROUTE_POLICY,
    ) {
        Ok(()) => {}
        Err(RouteDeny::Gate(d)) => return denied(d),
        Err(_) => return Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Adr008), "passkey"),
    }
    if let Err(f) = ctx.backend.touch_session(caller.row.id, now).await {
        return unavailable(f);
    }
    let (id, nonce, user) = match (random::<16>(), random::<32>(), random::<16>()) {
        (Ok(i), Ok(n), Ok(u)) => (i, n, u),
        (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
    };
    let row = ChallengeRow {
        id,
        purpose: ChallengePurpose::AddPasskey,
        session: Some(caller.row.id),
        action_digest: Some(fstp_cell_core::add_passkey_digest(r.command_id)),
        nonce,
        issued_at: now,
    };
    if let Err(f) = ctx.backend.put_challenge(row).await {
        return unavailable(f);
    }
    let uv = holds(&s, caller.view.account, now);
    let mut o = Object::with_capacity(2);
    o.insert("challenge_id", hex_value(&id));
    o.insert("public_key", creation_options(ctx, &nonce, &user, uv));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// An add passkey body: the registration, the challenge it answers, the
/// command id and the step-up.
struct AddPasskeyBody {
    registration: RegistrationBody,
    command_id: [u8; 16],
    stepup: [u8; 16],
}

fn decode_add_passkey(bytes: &[u8]) -> Result<AddPasskeyBody, BodyRefusal> {
    let o = body::object(bytes, CEREMONY_BODY_LIMIT)?;
    body::members(
        &o,
        &[
            "attestation_object",
            "challenge_id",
            "client_data_json",
            "command_id",
            "stepup",
        ],
        &["credential_id"],
    )?;
    if o.get("credential_id").is_some() {
        body::bytes_member(&o, "credential_id", MAX_CREDENTIAL)?;
    }
    Ok(AddPasskeyBody {
        registration: RegistrationBody {
            challenge_id: body::hex_member::<16>(&o, "challenge_id")?,
            response: RegistrationResponse {
                client_data_json: body::bytes_member(&o, "client_data_json", MAX_CLIENT_DATA)?,
                attestation_object: body::bytes_member(&o, "attestation_object", MAX_ATTESTATION)?,
            },
        },
        command_id: body::hex_member::<16>(&o, "command_id")?,
        stepup: body::hex_member::<16>(&o, "stepup")?,
    })
}

/// `POST /auth/passkeys` (high risk `AddPasskey`, design sections 8.3 and
/// 8.7): registers a further passkey for the session's own account.
///
/// In order: the body decodes (400). A magic-link session is refused
/// (403, I-78). The challenge must be a live `AddPasskey` challenge of
/// this session, drawn under the step-up of this command id, and the
/// route takes it once (403, the same reply for every cause), so a failed
/// registration starts again from the options. The gate then verifies the
/// registration over the challenge's nonce and the step-up in full
/// (`fstp_cell_core::gate::admit_add_passkey`). The batch records
/// `CredentialRegistered` with the key the gate verified and consumes the
/// step-up.
pub(crate) async fn add_passkey<B: Backend>(ctx: &Ctx<B>, req: &Request, caller: &Caller) -> Reply {
    let b = match decode_add_passkey(&req.body) {
        Ok(b) => b,
        Err(r) => return bad_body(r),
    };
    if !caller.view.method.phishing_resistant() {
        return stepup_refused();
    }
    let challenge_id = b.registration.challenge_id;
    let digest = fstp_cell_core::add_passkey_digest(b.command_id);
    let now = ctx.backend.now();
    let live = |row: &ChallengeRow| add_passkey_challenge(row, caller.row.id, &digest, now);
    match ctx.backend.challenge(challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if live(&row) => {}
        Ok(_) => return stepup_refused(),
    }
    let row = match ctx.backend.take_challenge(challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if live(&row) => row,
        Ok(_) => return stepup_refused(),
    };
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let view = match stepup_view(ctx, &s, b.stepup).await {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    let registration = Registration {
        response: &b.registration.response,
        rp: &ctx.cfg.rp,
        challenge: row.nonce,
    };
    let admitted = match fstp_cell_core::gate::admit_add_passkey(
        &s,
        &caller.view,
        &registration,
        b.command_id,
        view.as_ref(),
        now,
        &ROUTE_POLICY,
    ) {
        Ok(a) => a,
        Err(RouteDeny::Gate(d)) => return denied(d),
        Err(_) => return Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Adr008), "passkey"),
    };
    if let Err(f) = ctx.backend.touch_session(caller.row.id, now).await {
        return unavailable(f);
    }
    run(ctx, admitted).await
}

/// Whether session `row` of the caller's account is live at `now`, as the
/// gate would admit it: not ended by a record, no binding end after its
/// start, and inside P-72 under I-77 (design sections 5.4 and 8.2). The API
/// core's session port reads the same rule (ADR-026 record of lane L5).
pub(crate) fn live(s: &CellState, row: &SessionRow, holdings: bool, now: Timestamp) -> bool {
    let view = row.view();
    !s.auth().session_ended(row.id)
        && !s.binding_ended_between(row.account, row.started, now)
        && fstp_auth::admit_session(holdings, &view, now, &lifetimes(s)).is_ok()
}

const fn method_name(m: Method) -> &'static str {
    match m {
        Method::Passkey => "passkey",
        Method::EudiWallet => "eudi_wallet",
        Method::Opaque => "opaque",
        Method::MagicLink => "magic_link",
    }
}

/// The session rows a batch that ends sessions is decided with
/// (`fstp_cell_core::inputs::SessionRows`): each live row, and the
/// credential each passkey session logged in with. Rows are data, not
/// proof, and `decide` uses only those of the account its rule names.
fn session_rows(rows: &[SessionRow]) -> SessionRows {
    let logins = rows
        .iter()
        .filter_map(|r| {
            r.credential.as_ref().map(|c| SessionLogin {
                session: r.id,
                credential: c.clone(),
            })
        })
        .collect();
    SessionRows::new(rows.iter().map(SessionRow::view).collect(), logins)
}

/// The rows of a finished `read` that are live sessions of `a` on `s`, by
/// id. Samples the clock only after the read has finished, so changes
/// observed during that read use the later sample (P-72). The HTTP
/// session routes, recovery completion and the API core's session port
/// all list through it.
///
/// It takes the result of the read rather than the read's future. An
/// async wrapper would store that future again in each caller's state.
/// Debug-build route futures then outgrow a worker thread's stack.
///
/// # Errors
///
/// The error of `read`.
pub(crate) fn live_after<E>(
    s: &CellState,
    a: AccountId,
    read: Result<Vec<SessionRow>, E>,
    clock: impl FnOnce() -> Timestamp,
) -> Result<Vec<SessionRow>, E> {
    let mut rows = read?;
    let now = clock();
    let holdings = holds(s, a, now);
    rows.retain(|r| r.account == a && live(s, r, holdings, now));
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// The live sessions of the caller's account.
async fn live_sessions<B: Backend>(
    ctx: &Ctx<B>,
    s: &CellState,
    caller: &Caller,
) -> Result<Vec<SessionRow>, Reply> {
    let account = caller.view.account;
    let read = ctx.backend.sessions_of(account).await;
    live_after(s, account, read, || ctx.backend.now()).map_err(unavailable)
}

/// `GET /auth/sessions` (Session, R-LG-04): the account's own live
/// sessions, and no other account's.
pub(crate) async fn sessions<B: Backend>(ctx: &Ctx<B>, caller: &Caller) -> Reply {
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let rows = match live_sessions(ctx, &s, caller).await {
        Ok(r) => r,
        Err(reply) => return reply,
    };
    let list: Array = rows
        .iter()
        .map(|r| {
            let mut o = Object::with_capacity(5);
            o.insert("current", Value::Bool(r.id == caller.row.id));
            o.insert("id", hex_value(&r.id));
            o.insert("last_used", decimal(r.last_used.micros()));
            o.insert("method", Value::String(method_name(r.method).to_owned()));
            o.insert("started", decimal(r.started.micros()));
            Value::Object(o)
        })
        .collect();
    let mut o = Object::with_capacity(1);
    o.insert("sessions", Value::Array(list));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// The id of path parameter `name` as lowercase hexadecimal of `N` bytes.
fn param<const N: usize>(req: &Request, name: &'static str) -> Result<[u8; N], Reply> {
    req.param(name)
        .and_then(body::hex_array::<N>)
        .ok_or_else(|| bad_body(BodyRefusal::Member(name)))
}

/// `DELETE /auth/sessions/{id}` (Session, R-LG-04): only the session's own
/// account ends it. The gate admits `EndSession`, and the batch is decided
/// with the account's live session rows.
pub(crate) async fn end_session<B: Backend>(ctx: &Ctx<B>, req: &Request, caller: &Caller) -> Reply {
    let id = match param::<16>(req, "id") {
        Ok(id) => id,
        Err(r) => return r,
    };
    let command = CellCommand::Auth(fstp_auth::AuthCommand::EndSession { session: id });
    let command_id = match random::<16>() {
        Ok(i) => i,
        Err(r) => return r,
    };
    let (s, admitted) = match admit(
        ctx,
        caller,
        Action::Command(command),
        Some(command_id),
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let rows = match live_sessions(ctx, &s, caller).await {
        Ok(r) => r,
        Err(reply) => return reply,
    };
    let views: Vec<SessionView> = rows.iter().map(SessionRow::view).collect();
    if !may_end_session(&views, caller.view.account, id) {
        return Reply::refuse(StatusCode::NOT_FOUND, None, "session");
    }
    run(ctx, admitted.with_sessions(session_rows(&rows))).await
}

/// `GET /auth/devices` (Session, R-LG-04): the account's own live
/// passkeys.
pub(crate) async fn devices<B: Backend>(ctx: &Ctx<B>, caller: &Caller) -> Reply {
    let (s, _) = match admit(
        ctx,
        caller,
        Action::Read(ReadAction::ReadContent),
        None,
        None,
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let list: Array = own_credentials(&s, caller.view.account)
        .iter()
        .map(|id| {
            let mut o = Object::with_capacity(4);
            o.insert(
                "current",
                Value::Bool(caller.row.credential.as_deref() == Some(id.as_slice())),
            );
            o.insert("id", hex_value(id));
            // ADR-008, decided 2026-11-19: a suspect passkey is disabled.
            o.insert(
                "suspect",
                Value::Bool(s.auth().credential(id).is_some_and(|c| c.suspect)),
            );
            o.insert(
                "user_verified",
                Value::Bool(s.auth().credential(id).is_some_and(|c| c.user_verified)),
            );
            Value::Object(o)
        })
        .collect();
    // The caller's own account, which the account page names in the
    // step-up of a removal (`RevokeCredential {account, credential}`).
    let mut o = Object::with_capacity(2);
    o.insert(
        "account",
        Value::String(caller.view.account.raw().to_string()),
    );
    o.insert("devices", Value::Array(list));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// The ids a DELETE route takes from its query, since it has no body:
/// exactly `command_id=<32 hex>&stepup=<32 hex>`, in that order.
fn delete_query(req: &Request) -> Result<([u8; 16], [u8; 16]), Reply> {
    let refuse = || bad_body(BodyRefusal::Member("command_id"));
    let q = req.query().ok_or_else(refuse)?;
    let (a, b) = q.split_once('&').ok_or_else(refuse)?;
    let id = a
        .strip_prefix("command_id=")
        .and_then(body::hex_array::<16>)
        .ok_or_else(refuse)?;
    let stepup = b
        .strip_prefix("stepup=")
        .and_then(body::hex_array::<16>)
        .ok_or_else(|| bad_body(BodyRefusal::Member("stepup")))?;
    Ok((id, stepup))
}

/// `DELETE /auth/devices/{id}?command_id=..&stepup=..` (high risk
/// `ChangeLoginMethods`, R-LG-04). The gate checks the step-up for
/// `RevokeCredential` of the caller's own credential. The batch is decided
/// with the account's live session rows, so it ends the sessions that
/// credential logged in.
pub(crate) async fn remove_device<B: Backend>(
    ctx: &Ctx<B>,
    req: &Request,
    caller: &Caller,
) -> Reply {
    let Some(credential) = req
        .param("id")
        .and_then(|p| body::hex_vec(p, MAX_CREDENTIAL))
    else {
        return bad_body(BodyRefusal::Member("id"));
    };
    let (command_id, stepup) = match delete_query(req) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let command = CellCommand::Auth(fstp_auth::AuthCommand::RevokeCredential {
        account: caller.view.account,
        credential,
    });
    let (s, admitted) = match admit(
        ctx,
        caller,
        Action::Command(command),
        Some(command_id),
        Some(stepup),
    )
    .await
    {
        Ok(x) => x,
        Err(reply) => return reply,
    };
    let rows = match live_sessions(ctx, &s, caller).await {
        Ok(r) => r,
        Err(reply) => return reply,
    };
    run(ctx, admitted.with_sessions(session_rows(&rows))).await
}

/// `POST /auth/recovery/{case}/approve` (high risk `ApproveRecovery`,
/// I-79): `{command_id, stepup}`. The gate checks the step-up, and the
/// engine decides the approval with the vault's identity answers.
pub(crate) async fn approve_recovery<B: Backend>(
    ctx: &Ctx<B>,
    req: &Request,
    caller: &Caller,
) -> Reply {
    let case = match param::<16>(req, "case") {
        Ok(c) => c,
        Err(r) => return r,
    };
    let r = match decode_command_body(&req.body) {
        Ok(r) => r,
        Err(e) => return bad_body(e),
    };
    if r.command.is_some() {
        return bad_body(BodyRefusal::Member("command"));
    }
    let command = CellCommand::Auth(fstp_auth::AuthCommand::ApproveRecovery { case });
    match admit(
        ctx,
        caller,
        Action::Command(command),
        Some(r.command_id),
        r.stepup,
    )
    .await
    {
        Ok((_, admitted)) => {
            let reply = run(ctx, admitted).await;
            // The holder receives a fresh enrolment token (section
            // "Recovery" below).
            if reply.is_success() {
                send_enrolment(ctx, case).await;
            }
            reply
        }
        Err(reply) => reply,
    }
}

// ---------------------------------------------------------------------------
// Recovery (design section 8.5, I-79, lane m3/login-m2http).
//
// Body forms, Interim, pending Daniel (design section 8.7 fixes the routes
// but no bodies). They follow the contract of `web/src/auth/pages/recovery.ts`:
//
// 1. `POST /auth/recovery {email}` answers 202 and the same for every
//    address. For an address of the keyed login email index, the cell
//    draws a case reference, commits `RequestRecovery`, stores the email
//    proof token's digest `SHA-256(case || token)` (`auth.token`, kind
//    `RecoveryEmail`, the case lifetime) and sends the case and the token
//    to the login email through the proof mail port (`crate::mail`).
// 2. `POST /auth/recovery/{case}/email {token}` takes the token once and
//    commits `ProveRecoveryEmail` (`gate::admit_recovery_email`). It
//    answers `{path}`, the path recomputed at that instant, and for
//    `EmailThenPasskey` also `enrolment`: a one-time enrolment token of
//    the case, stored as `SHA-256(case || enrolment)` (kind
//    `RecoveryEnrolment`, `fstp_cell_core::lifetimes::RECOVERY_ENROLMENT_TOKEN_US`).
// 3. An approval (`.../approve`) or an accepted operator ticket sends a
//    fresh enrolment token of the case to the holder's login email
//    (`ProofKind::RecoveryEnrolment`). Only the holder of the email sees
//    an enrolment token, never an approving admin or a staff member.
// 4. `POST /auth/recovery/{case}/complete` takes one of three bodies:
//    - `{ticket}`: an operator ticket of the `OperatorProcess` path, as
//      `fstp_auth::codec::encode_operator_ticket` writes it, in hex. It
//      must verify under the pinned control-plane key, name this cell and
//      this case, be within its expiry and carry two staff approvals
//      (`fstp_auth::recovery::accept_ticket`). The cell records each
//      accepted ticket, so a second use is refused (issue 6 L11).
//      The case must be open with its email proven and hold no ticket.
//      The cell keeps it for the completion. No record form for a ticket
//      exists, so none is written; the completion's record shows the
//      operator path to the tenant.
//    - `{token}`: the creation options of a registration challenge bound
//      to `SHA-256(case || token)`, for an enrolment token.
//    - `{attestation_object, challenge_id, client_data_json, token}` (and
//      an optional `credential_id`): the completion. The challenge is
//      taken once, the gate admits `CompleteRecovery` with the live
//      sessions of the holder (`gate::admit_proven_recovery_completion`),
//      and only then is the enrolment token taken. The new passkey
//      session starts one microsecond after the completion's instant, so
//      the completion, which ends every session that started by its
//      instant, never ends it.

/// `POST /auth/recovery` (Public, design section 8.5): `{email}`. The one
/// reply is 202 whether or not the address holds an account.
///
/// L12, issue 6: the work is uniform too, as for `POST
/// /auth/magic/request`. A known and an unknown address run the same steps
/// in the same order ([`open_recovery`]): read the state, open the case,
/// store the token row, send the proof. An unknown address, or a case that
/// cannot open, runs the decoy of each storing step
/// ([`Backend::recovery_decoy`]), which does the read side of the step and
/// writes nothing. No early return skips a costly step.
pub(crate) async fn recovery_request<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let email = match decode_email(&req.body) {
        Ok(e) => e,
        Err(r) => return bad_body(r),
    };
    // ADR-024, M8: the per-target limit. The per-peer limit sits in the
    // dispatcher. The charge is the same for every address, and a request
    // over it runs no step, so the answer tells nothing about the account.
    let within = ctx.limits.mail_target(
        crate::routes::limits::target_digest(&email),
        ctx.backend.now().micros(),
    );
    let account = match ctx.backend.login_account(email).await {
        Ok(a) => a,
        Err(f) => return unavailable(f),
    };
    if within {
        // Errors on this path are not shown (uniform reply).
        let _ = open_recovery(ctx, account).await;
    }
    magic_accepted()
}

/// Opens a case for `account`, if it exists and the gate admits it, and
/// sends its email proof. Every case runs the same four steps (L12):
/// state, case, token row, send. A case that opens nothing runs the
/// decoys of the steps it does not take.
async fn open_recovery<B: Backend>(ctx: &Ctx<B>, account: Option<AccountId>) -> Result<(), ()> {
    let mode = ctx.backend.deployment();
    let case = random::<16>();
    let token = random::<32>();
    let command_id = random::<16>();
    let state = ctx.backend.state().await;
    let now = ctx.backend.now();
    // ADR-026 record of lane L12: the first admin before its enrolment has
    // nothing to recover, and its login email alone opens no case. The
    // decoys keep the steps uniform.
    let admitted = match (&state, account, mode, &case, &command_id) {
        (Ok(s), Some(a), Some(mode), Ok(case), Ok(command_id)) if !s.first_admin_unenrolled(a) => {
            fstp_cell_core::gate::admit_recovery_request(s, *case, a, mode, *command_id, now).ok()
        }
        _ => None,
    };
    let decoy = token.as_ref().copied().unwrap_or([0u8; 32]);
    let (Some(account), Some(admitted), Ok(token), Ok(case)) = (account, admitted, token, case)
    else {
        decoys(ctx, decoy, 0).await;
        return Err(());
    };
    if !matches!(ctx.backend.execute(admitted).await, Ok(Ok(_))) {
        decoys(ctx, decoy, 1).await;
        return Err(());
    }
    let row = TokenRow {
        digest: fstp_cell_core::gate::recovery_token_digest(case, &token),
        kind: TokenKind::RecoveryEmail,
        account,
        issued_at: now,
    };
    if ctx.backend.put_token(row).await.is_err() {
        decoys(ctx, decoy, 2).await;
        return Err(());
    }
    ctx.backend
        .send_recovery_proof(account, case, token)
        .await
        .map_err(|_| ())
}

/// Runs the recovery decoys from storing step `from` on, so a request that
/// stops early still takes every step (L12, issue 6).
async fn decoys<B: Backend>(ctx: &Ctx<B>, token: [u8; 32], from: u8) {
    for step in from..3 {
        let _ = ctx.backend.recovery_decoy(token, step).await;
    }
}

/// The proof the route holds for `token` of `case` and its row.
fn recovery_proof(token: [u8; 32], row: &TokenRow) -> fstp_cell_core::gate::RecoveryToken {
    fstp_cell_core::gate::RecoveryToken {
        token,
        row_digest: row.digest,
        row_account: row.account,
        issued_at: row.issued_at,
    }
}

/// `POST /auth/recovery/{case}/email` (Public, design section 8.5):
/// `{token}`, the email proof of the case (section comment above).
pub(crate) async fn recovery_email<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let case = match param::<16>(req, "case") {
        Ok(c) => c,
        Err(r) => return r,
    };
    let token = match decode_token(&req.body) {
        Ok(t) => t,
        Err(r) => return bad_body(r),
    };
    let digest = fstp_cell_core::gate::recovery_token_digest(case, &token);
    let row = match ctx
        .backend
        .take_token(digest, TokenKind::RecoveryEmail)
        .await
    {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(r)) => r,
    };
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let command_id = match random::<16>() {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(mode) = ctx.backend.deployment() else {
        return unavailable(crate::routes::BackendFault::Unavailable);
    };
    let now = ctx.backend.now();
    let proof = recovery_proof(token, &row);
    let admitted =
        match fstp_cell_core::gate::admit_recovery_email(&s, case, &proof, command_id, now) {
            Ok(a) => a,
            Err(RouteDeny::Gate(d)) => return denied(d),
            Err(_) => return login_refused(Rule::Adr008),
        };
    match ctx.backend.execute(admitted).await {
        Err(f) => return unavailable(f),
        Ok(Err(e)) => return exec_failed(&e),
        Ok(Ok(_)) => {}
    }
    let roster = fstp_auth::RosterView::from_roster(s.engine().core.roster(), now);
    let tenant = fstp_auth::TenantView {
        admins: s.tenant().admins(),
    };
    let path = fstp_auth::recovery::path_for(&roster, &tenant, row.account, mode);
    let mut o = Object::with_capacity(2);
    if path == fstp_auth::RecoveryPath::EmailThenPasskey {
        let enrolment = match put_enrolment(ctx, case, row.account, now).await {
            Ok(e) => e,
            Err(r) => return r,
        };
        o.insert("enrolment", hex_value(&enrolment));
    }
    o.insert("path", Value::String(path_name(path).to_owned()));
    Reply::json(StatusCode::OK, &Value::Object(o))
}

/// The name of `path` in a reply, as `web/src/auth/pages/recovery.ts`
/// reads it.
const fn path_name(path: fstp_auth::RecoveryPath) -> &'static str {
    match path {
        fstp_auth::RecoveryPath::EmailThenPasskey => "EmailThenPasskey",
        fstp_auth::RecoveryPath::SecondAdmin => "SecondAdmin",
        fstp_auth::RecoveryPath::OperatorProcess => "OperatorProcess",
        fstp_auth::RecoveryPath::HostConsole => "HostConsole",
    }
}

/// Stores a fresh one-time enrolment token of `case` for `account` and
/// gives it (section comment above).
async fn put_enrolment<B: Backend>(
    ctx: &Ctx<B>,
    case: [u8; 16],
    account: AccountId,
    now: Timestamp,
) -> Result<[u8; 32], Reply> {
    let enrolment = random::<32>()?;
    let row = TokenRow {
        digest: fstp_cell_core::gate::recovery_token_digest(case, &enrolment),
        kind: TokenKind::RecoveryEnrolment,
        account,
        issued_at: now,
    };
    ctx.backend.put_token(row).await.map_err(unavailable)?;
    Ok(enrolment)
}

/// Sends a fresh enrolment token of `case` to its holder's login email,
/// after an approval or an accepted operator ticket (section comment
/// above). A failure here is not shown: the step itself is recorded, and
/// a later approval or ticket sends a new token.
async fn send_enrolment<B: Backend>(ctx: &Ctx<B>, case: [u8; 16]) {
    send_enrolment_by(&*ctx.backend, case).await;
}

/// [`send_enrolment`] through `backend` alone, as the API core's recovery
/// port sends it after its approval (ADR-026 record of lane L5).
pub(crate) async fn send_enrolment_by<B: Backend>(backend: &B, case: [u8; 16]) {
    let Ok(s) = backend.state().await else {
        return;
    };
    let Some(c) = s.auth().recovery(case) else {
        return;
    };
    let now = backend.now();
    let Ok(enrolment) = fstp_crypto::random_array::<32>() else {
        return;
    };
    let row = TokenRow {
        digest: fstp_cell_core::gate::recovery_token_digest(case, &enrolment),
        kind: TokenKind::RecoveryEnrolment,
        account: c.account,
        issued_at: now,
    };
    if backend.put_token(row).await.is_ok() {
        let _ = backend
            .send_recovery_enrolment(c.account, case, enrolment)
            .await;
    }
}

/// The longest operator ticket body: the encoded ticket with its
/// composite signature, in bytes.
const MAX_TICKET: usize = 8 * 1024;

/// A body of `POST /auth/recovery/{case}/complete` (section comment).
enum CompleteBody {
    Ticket(Vec<u8>),
    Options([u8; 32]),
    Complete {
        enrolment: [u8; 32],
        registration: RegistrationBody,
    },
}

fn decode_complete(bytes: &[u8]) -> Result<CompleteBody, BodyRefusal> {
    let o = body::object(bytes, CEREMONY_BODY_LIMIT)?;
    if o.get("ticket").is_some() {
        body::members(&o, &["ticket"], &[])?;
        return body::bytes_member(&o, "ticket", MAX_TICKET).map(CompleteBody::Ticket);
    }
    if o.get("challenge_id").is_none() {
        body::members(&o, &["token"], &[])?;
        return body::hex_member::<32>(&o, "token").map(CompleteBody::Options);
    }
    body::members(
        &o,
        &[
            "attestation_object",
            "challenge_id",
            "client_data_json",
            "token",
        ],
        &["credential_id"],
    )?;
    if o.get("credential_id").is_some() {
        body::bytes_member(&o, "credential_id", MAX_CREDENTIAL)?;
    }
    Ok(CompleteBody::Complete {
        enrolment: body::hex_member::<32>(&o, "token")?,
        registration: RegistrationBody {
            challenge_id: body::hex_member::<16>(&o, "challenge_id")?,
            response: RegistrationResponse {
                client_data_json: body::bytes_member(&o, "client_data_json", MAX_CLIENT_DATA)?,
                attestation_object: body::bytes_member(&o, "attestation_object", MAX_ATTESTATION)?,
            },
        },
    })
}

/// `POST /auth/recovery/{case}/complete` (Ceremony, I-79, design section
/// 8.5): an operator ticket, the creation options, or the completion
/// (section comment above).
pub(crate) async fn recovery_complete<B: Backend>(ctx: &Ctx<B>, req: &Request) -> Reply {
    let case = match param::<16>(req, "case") {
        Ok(c) => c,
        Err(r) => return r,
    };
    match decode_complete(&req.body) {
        Err(r) => bad_body(r),
        Ok(CompleteBody::Ticket(bytes)) => apply_ticket(ctx, case, bytes).await,
        Ok(CompleteBody::Options(enrolment)) => {
            let (id, nonce, user) = match (random::<16>(), random::<32>(), random::<16>()) {
                (Ok(i), Ok(n), Ok(u)) => (i, n, u),
                (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
            };
            let row = ChallengeRow {
                id,
                purpose: ChallengePurpose::Recovery,
                session: None,
                action_digest: Some(fstp_cell_core::gate::recovery_token_digest(
                    case, &enrolment,
                )),
                nonce,
                issued_at: ctx.backend.now(),
            };
            if let Err(f) = ctx.backend.put_challenge(row).await {
                return unavailable(f);
            }
            // UV is asked always: the path, and so its UV rule, is known
            // only at completion (as for an invitation).
            let mut o = Object::with_capacity(2);
            o.insert("challenge_id", hex_value(&id));
            o.insert("public_key", creation_options(ctx, &nonce, &user, true));
            Reply::json(StatusCode::OK, &Value::Object(o))
        }
        Ok(CompleteBody::Complete {
            enrolment,
            registration,
        }) => complete_recovery(ctx, case, enrolment, registration).await,
    }
}

/// A refused operator ticket: 403 under I-79.
fn ticket_refused() -> Reply {
    Reply::refuse(StatusCode::FORBIDDEN, Some(Rule::Spec("I-79")), "ticket")
}

/// Keeps the verified operator ticket `bytes` of `case` (section comment).
async fn apply_ticket<B: Backend>(ctx: &Ctx<B>, case: [u8; 16], bytes: Vec<u8>) -> Reply {
    let Some(key) = ctx.backend.operator_key() else {
        return ticket_refused();
    };
    // Issue 6 L11: the ticket names this cell and is within its expiry.
    let now = ctx.backend.now().micros();
    if fstp_auth::recovery::accept_ticket(&bytes, ctx.cfg.cell, case, now, &key).is_err() {
        return ticket_refused();
    }
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let open = s
        .auth()
        .recovery(case)
        .is_some_and(|c| c.completed.is_none() && c.email_proven);
    if !open {
        return ticket_refused();
    }
    match ctx.backend.put_operator_ticket(case, bytes).await {
        Err(f) => unavailable(f),
        Ok(false) => Reply::refuse(StatusCode::CONFLICT, Some(Rule::Spec("I-79")), "ticket"),
        Ok(true) => {
            send_enrolment(ctx, case).await;
            let mut o = Object::with_capacity(1);
            o.insert("status", Value::String("accepted".to_owned()));
            Reply::json(StatusCode::OK, &Value::Object(o))
        }
    }
}

/// The completion of `case` (section comment above).
async fn complete_recovery<B: Backend>(
    ctx: &Ctx<B>,
    case: [u8; 16],
    enrolment: [u8; 32],
    b: RegistrationBody,
) -> Reply {
    let digest = fstp_cell_core::gate::recovery_token_digest(case, &enrolment);
    let bound = |row: &ChallengeRow| {
        row.purpose == ChallengePurpose::Recovery
            && row
                .action_digest
                .is_some_and(|d| fstp_crypto::constant_time_eq(&d, &digest))
    };
    match ctx.backend.challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => {}
        Ok(_) => return login_refused(Rule::Adr008),
    }
    let row = match ctx.backend.take_challenge(b.challenge_id).await {
        Err(f) => return unavailable(f),
        Ok(Some(row)) if bound(&row) => row,
        Ok(_) => return login_refused(Rule::Adr008),
    };
    let now = ctx.backend.now();
    if !fresh(row.issued_at, now, CHALLENGE_US) {
        return login_refused(Rule::Adr008);
    }
    let registration = Registration {
        response: &b.response,
        rp: &ctx.cfg.rp,
        challenge: row.nonce,
    };
    let token = match ctx
        .backend
        .token(digest, TokenKind::RecoveryEnrolment)
        .await
    {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(t)) => t,
    };
    let Some(mode) = ctx.backend.deployment() else {
        return unavailable(crate::routes::BackendFault::Unavailable);
    };
    let ticket = match ctx.backend.operator_ticket(case).await {
        Err(f) => return unavailable(f),
        Ok(None) => None,
        Ok(Some(bytes)) => ctx.backend.operator_key().and_then(|key| {
            // Its time was checked when the cell accepted it.
            fstp_auth::recovery::accept_stored_ticket(&bytes, ctx.cfg.cell, case, &key).ok()
        }),
    };
    let s = match ctx.backend.state().await {
        Ok(s) => s,
        Err(f) => return unavailable(f),
    };
    let account = token.account;
    let read = ctx.backend.sessions_of(account).await;
    let rows = match live_after(&s, account, read, || ctx.backend.now()) {
        Ok(r) => r,
        Err(f) => return unavailable(f),
    };
    let command_id = match random::<16>() {
        Ok(id) => id,
        Err(r) => return r,
    };
    let admitted = match fstp_cell_core::gate::admit_proven_recovery_completion(
        &s,
        case,
        &recovery_proof(enrolment, &token),
        &registration,
        session_rows(&rows),
        mode,
        ticket,
        command_id,
        now,
    ) {
        Ok(a) => a,
        Err(RouteDeny::Gate(d)) => return denied(d),
        Err(_) => return login_refused(Rule::Spec("I-79")),
    };
    let credential = match admitted.action() {
        Action::Command(CellCommand::Auth(fstp_auth::AuthCommand::CompleteRecovery {
            credential,
            ..
        })) => credential.clone(),
        _ => return Reply::refuse(StatusCode::INTERNAL_SERVER_ERROR, None, "internal"),
    };
    // The token is taken only once the gate admitted the completion, so a
    // completion refused for missing evidence leaves it for a retry.
    match ctx
        .backend
        .take_token(digest, TokenKind::RecoveryEnrolment)
        .await
    {
        Err(f) => return unavailable(f),
        Ok(None) => return login_refused(Rule::Adr008),
        Ok(Some(_)) => {}
    }
    match ctx.backend.execute(admitted).await {
        Err(f) => unavailable(f),
        Ok(Err(e)) => exec_failed(&e),
        Ok(Ok(_)) => {
            // H-21, I-79, issue 6 M5 (lane L2): the completion committed, so
            // every agent grant of the account ends now. The token check
            // refuses every older grant even if this call fails.
            ctx.backend.revoke_all_agents(account).await;
            let started = Timestamp::from_micros(now.micros().saturating_add(1));
            open_session_at(ctx, account, Method::Passkey, Some(credential), started).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The base64url encoder writes RFC 4648 section 10 vectors unpadded.
    #[test]
    fn base64url_vectors() {
        for (input, want) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ] {
            assert_eq!(base64url(input), want);
        }
    }
}
