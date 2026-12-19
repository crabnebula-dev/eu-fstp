//! What the routes need from the cell runtime (design sections 4.2, 5.2
//! and 5.4).
//!
//! The route layer holds no state of its own. It reads the folded ledger
//! and runs admitted commands through the engine, and it reads and writes
//! the operational rows of design section 4.2: sessions, challenges,
//! tokens and sign counts. [`Backend`] names each of these. The cell's
//! engine (lane W3a agent two) implements it over `PgRecordStore` and the
//! application database. `crate::routes::memory::MemoryBackend`
//! implements it in memory for tests, behind the test-only `memory`
//! feature.
//!
//! Every call is async, so a backend over the database never blocks a
//! request task. A [`BackendFault`] makes the route answer 503: the
//! request fails closed and nothing is decided on partial data.

use std::future::Future;
use std::sync::Arc;

use fstp_auth::Method;
use fstp_cell_core::CellState;
use fstp_cell_core::driver::{Done, ExecError};
use fstp_cell_core::gate::Admitted;
use fstp_domain::id::AccountId;
use fstp_domain::time::Timestamp;

/// Why the backend did not answer. It carries no detail, so a refusal
/// never shows storage content (R-NF-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendFault {
    /// The database, the engine or the outbox is unavailable.
    Unavailable,
}

/// One row of `auth.session` (design section 4.2), with the credential a
/// passkey session logged in with (`fstp_auth::session::SessionLogin`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRow {
    /// The session id.
    pub id: [u8; 16],
    /// The account.
    pub account: AccountId,
    /// The login method.
    pub method: Method,
    /// When the session started.
    pub started: Timestamp,
    /// When the session was last used.
    pub last_used: Timestamp,
    /// The credential a passkey session logged in with.
    pub credential: Option<Vec<u8>>,
}

impl SessionRow {
    /// The session as the gate reads it.
    #[must_use]
    pub fn view(&self) -> fstp_auth::SessionView {
        fstp_auth::SessionView {
            id: self.id,
            account: self.account,
            method: self.method,
            started: self.started,
            last_used: self.last_used,
        }
    }
}

/// The purpose a challenge is bound to (ADR-008 "Challenges").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// A passkey login.
    Login,
    /// A step-up for one action digest in one session.
    StepUp,
    /// The registration of a first passkey in an invitation ceremony
    /// (design section 8.3), bound to the digest of the invitation proof
    /// its options call named.
    Registration,
    /// The registration of the first passkey of a self-registration
    /// (design section 8.3 ceremony 2), bound to the digest of the email
    /// proof token its options call named.
    Signup,
    /// The registration of the new passkey of a recovery completion
    /// (design section 8.5), bound to the digest of the case and its
    /// enrolment token.
    Recovery,
    /// The registration of a further passkey of the session's own account
    /// (high risk `AddPasskey`, design section 8.3), bound to the session.
    /// The `AddPasskey` step-up names its id
    /// (`fstp_cell_core::add_passkey_digest`).
    AddPasskey,
}

/// One row of `auth.challenge` (design section 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeRow {
    /// The challenge id.
    pub id: [u8; 16],
    /// The purpose.
    pub purpose: ChallengePurpose,
    /// The session of a step-up challenge.
    pub session: Option<[u8; 16]>,
    /// The action digest of a step-up challenge, or the invitation proof
    /// digest a registration challenge is bound to
    /// (`fstp_auth::ceremony::token_digest` or `split_token_digest`).
    pub action_digest: Option<[u8; 32]>,
    /// The nonce the challenge was made from, or the challenge itself for
    /// a login.
    pub nonce: [u8; 32],
    /// When it was issued.
    pub issued_at: Timestamp,
}

/// The kind of a single-use token in `auth.token` (design section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// A magic link.
    MagicLink,
    /// The email proof of a self-registration. Its row names the new
    /// account the route drew (design section 8.3 ceremony 2).
    SignupProof,
    /// The email proof of a recovery case (design section 8.5). Its
    /// digest is `SHA-256(case || token)`, so it proves one case only.
    RecoveryEmail,
    /// The one-time enrolment token of a recovery case, given to the
    /// holder who proved the email (design section 8.5). Its digest is
    /// `SHA-256(case || token)`.
    RecoveryEnrolment,
}

/// One row of `auth.token`. Only the token's SHA-256 digest is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRow {
    /// The SHA-256 digest of the token.
    pub digest: [u8; 32],
    /// The kind.
    pub kind: TokenKind,
    /// The account.
    pub account: AccountId,
    /// When it was issued.
    pub issued_at: Timestamp,
}

/// One row of `audit.anchor` (design section 4.2), as an Auditor or a
/// tenant admin reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRow {
    /// The chain position.
    pub n: u64,
    /// The chain link.
    pub link: [u8; 32],
    /// UTC microseconds.
    pub at: i64,
    /// The witness sequence of the receipt.
    pub witness_seq: u64,
}

/// One erasure-log entry (ADR-007, design section 5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErasureRow {
    /// The text id.
    pub text: [u8; 16],
    /// When the erasure was requested, UTC microseconds.
    pub requested_at: i64,
    /// When it completed, if it did.
    pub completed_at: Option<i64>,
    /// The cause, as a closed code.
    pub cause: u16,
    /// The programme the text belongs to, or `None` for a tenant-wide text
    /// such as a login email (G30, Q42).
    pub programme: Option<u128>,
}

/// The most login and registration challenges a backend holds (ADR-024,
/// M8, H-21). A challenge older than
/// [`crate::routes::CHALLENGE_US`] is purged when the next one is stored.
/// At the bound, storing a challenge fails closed.
pub const MAX_CHALLENGES: usize = 4096;

/// What the routes need from the cell runtime.
pub trait Backend: Send + Sync + 'static {
    /// The cell clock, UTC microseconds.
    fn now(&self) -> Timestamp;

    /// The creator shell facts of `cmd` on `state` (`crate::shell`). The
    /// default holds none, so every check that needs one fails closed.
    fn creator_facts(
        &self,
        state: &CellState,
        cmd: &fstp_creator::CreatorCommand,
    ) -> fstp_cell_core::creator::CreatorFacts {
        let _ = (state, cmd);
        fstp_cell_core::creator::CreatorFacts::default()
    }

    /// The Guide inputs of the publication of `call` on `state` (I-52,
    /// `crate::shell`). The default holds none, so the publication is
    /// refused with I-52.
    fn guide_inputs(
        &self,
        state: &CellState,
        call: fstp_domain::id::CallId,
    ) -> Option<fstp_cell_core::creator::GuideInputs> {
        let _ = (state, call);
        None
    }

    /// The creator shell facts of `cmd` on `state` for its request: the
    /// shell may run its probes first (ADR-027). The default is
    /// [`Backend::creator_facts`].
    fn creator_facts_fresh<'a>(
        &'a self,
        state: &'a CellState,
        cmd: &'a fstp_creator::CreatorCommand,
    ) -> impl Future<Output = fstp_cell_core::creator::CreatorFacts> + Send + 'a {
        std::future::ready(self.creator_facts(state, cmd))
    }

    /// The Guide inputs of the publication of `call` on `state`, with the
    /// stored texts the shell reads in the request (ADR-027). The default
    /// is [`Backend::guide_inputs`].
    fn guide_inputs_fresh<'a>(
        &'a self,
        state: &'a CellState,
        call: fstp_domain::id::CallId,
    ) -> impl Future<Output = Option<fstp_cell_core::creator::GuideInputs>> + Send + 'a {
        std::future::ready(self.guide_inputs(state, call))
    }

    /// The cell's vault ticket key: the Ed25519 key of purpose `Ticket`
    /// on the App chain (ADR-004, design section 6.5), whose public key
    /// the vault pins. `None` when the cell holds none, and then no ticket
    /// route commits an issue (it answers 501).
    fn ticket_key(&self) -> Option<Arc<fstp_crypto::sig::Ed25519SigningKey>> {
        None
    }

    /// The source of the texts a public view may show (`crate::public`,
    /// I-87, R-PB-03). The default holds no public text, so every call
    /// and grant that needs one is hidden.
    fn public_texts(&self) -> Arc<dyn crate::public::PublicTextSource> {
        Arc::new(crate::public::NoPublicTexts)
    }

    /// The store of anonymous drafts (ADR-032). `None` answers every
    /// draft route 503, so nothing is kept without a store.
    fn anonymous_drafts(&self) -> Option<Arc<dyn fstp_api_core::anon::AnonymousDrafts>> {
        None
    }

    /// Lane L2 hook (H-21, I-79, issue 6 M5): ends every agent grant of
    /// `account` at the cell's authorisation server (`crate::oauth`). The
    /// recovery route calls it after a completion commits. The default
    /// holds no server, so it ends nothing. The token check of
    /// `crate::oauth` refuses every grant older than the recovery anyway.
    fn revoke_all_agents(&self, account: AccountId) -> impl Future<Output = ()> + Send {
        let _ = account;
        std::future::ready(())
    }

    /// The state folded to the engine's head.
    fn state(&self) -> impl Future<Output = Result<Arc<CellState>, BackendFault>> + Send;

    /// Runs one admitted command through the engine (design section 5.2).
    /// It is the only way a command reaches `DriverCore`.
    fn execute(
        &self,
        admitted: Admitted,
    ) -> impl Future<Output = Result<Result<Done, ExecError>, BackendFault>> + Send;

    /// The live session whose token has the SHA-256 digest `token`.
    fn session(
        &self,
        token: [u8; 32],
    ) -> impl Future<Output = Result<Option<SessionRow>, BackendFault>> + Send;

    /// Every session row of `account`.
    fn sessions_of(
        &self,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<SessionRow>, BackendFault>> + Send;

    /// Every session row of the cell. The command route decides each
    /// command with them, so a grant, an end or a vault reaction in its
    /// batch names every session it ends (design section 5.1
    /// "Reactions", lane m3/cycle-steps).
    fn all_sessions(&self) -> impl Future<Output = Result<Vec<SessionRow>, BackendFault>> + Send;

    /// Opens a session under the token digest `token`.
    fn open_session(
        &self,
        token: [u8; 32],
        row: SessionRow,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// Records a use of session `id` at `at`, for the idle lifetime.
    fn touch_session(
        &self,
        id: [u8; 16],
        at: Timestamp,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// Stores a challenge.
    fn put_challenge(
        &self,
        row: ChallengeRow,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// Reads challenge `id` without consuming it.
    ///
    /// A step-up challenge is never taken by a route. It ends only by the
    /// `auth_log.stepup_consumed` row that the writer inserts with
    /// `StepUpConsumed` (design section 4.2, ADR-008). A login route reads
    /// the row first and takes it only once its purpose is a login, so no
    /// request burns a challenge of another purpose.
    ///
    /// The provided body fails closed: a backend that does not override it
    /// answers every passkey login and step-up with 503. The memory backend
    /// overrides it, and the engine's backend (lane w3ae) must too.
    fn challenge(
        &self,
        id: [u8; 16],
    ) -> impl Future<Output = Result<Option<ChallengeRow>, BackendFault>> + Send {
        let _ = id;
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// Takes login or registration challenge `id`, at most once: a second
    /// take finds nothing. Only the passkey login route and the ceremony
    /// routes take a challenge, each only of its own purpose.
    fn take_challenge(
        &self,
        id: [u8; 16],
    ) -> impl Future<Output = Result<Option<ChallengeRow>, BackendFault>> + Send;

    /// The stored sign count of `credential`, zero when none is stored.
    fn sign_count(
        &self,
        credential: Vec<u8>,
    ) -> impl Future<Output = Result<u32, BackendFault>> + Send;

    /// Stores the sign count of `credential`.
    fn set_sign_count(
        &self,
        credential: Vec<u8>,
        count: u32,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// The account whose login email is `email`, through the keyed lookup
    /// of design section 4.2. The backend normalises the address.
    fn login_account(
        &self,
        email: String,
    ) -> impl Future<Output = Result<Option<AccountId>, BackendFault>> + Send;

    /// Stores a single-use token.
    fn put_token(&self, row: TokenRow) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// Takes the token of `kind` with digest `digest`, at most once.
    fn take_token(
        &self,
        digest: [u8; 32],
        kind: TokenKind,
    ) -> impl Future<Output = Result<Option<TokenRow>, BackendFault>> + Send;

    /// Puts a magic link for `account` with `token` into the outbox. M6
    /// delivers it.
    fn send_magic_link(
        &self,
        account: AccountId,
        token: [u8; 32],
    ) -> impl Future<Output = Result<(), BackendFault>> + Send;

    /// The decoy of one storing step of a magic-link request for an address
    /// that holds no account, or that may get no link (L12, issue 6).
    /// `step` 0 stands for [`Backend::put_token`] and 1 for
    /// [`Backend::send_magic_link`]. It does the read side of that step and
    /// writes and sends nothing, so a known and an unknown address take the
    /// same steps. The provided body does nothing.
    fn magic_link_decoy(
        &self,
        token: [u8; 32],
        step: u8,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (token, step);
        std::future::ready(Ok(()))
    }

    /// Sends the email proof `token` of a self-registration to `email`
    /// through the cell's proof mail port (`crate::mail`). The provided
    /// body fails closed.
    fn send_signup_proof(
        &self,
        email: String,
        token: [u8; 32],
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (email, token);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// The live token of `kind` with digest `digest`, without taking it.
    /// The provided body fails closed.
    fn token(
        &self,
        digest: [u8; 32],
        kind: TokenKind,
    ) -> impl Future<Output = Result<Option<TokenRow>, BackendFault>> + Send {
        let _ = (digest, kind);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// Keeps `email` as the address the self-registration of `account`
    /// proves, until [`Backend::bind_signup_email`]. The provided body
    /// keeps nothing.
    fn note_signup_email(
        &self,
        account: AccountId,
        email: String,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (account, email);
        std::future::ready(Ok(()))
    }

    /// Makes the address kept for `account` its login email, through the
    /// keyed index (design section 4.2). `false` when the address is the
    /// login email of another account. The provided body keeps no index
    /// and answers `true`.
    fn bind_signup_email(
        &self,
        account: AccountId,
    ) -> impl Future<Output = Result<bool, BackendFault>> + Send {
        let _ = account;
        std::future::ready(Ok(true))
    }

    /// Keeps `email` as the address of the invitation whose token digest
    /// is `digest`, until [`Backend::bind_invitation_email`]. The provided
    /// body fails closed.
    fn note_invitation_email(
        &self,
        digest: [u8; 32],
        email: String,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (digest, email);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// Makes the address kept for the invitation `digest` the login email
    /// of `account`, which enrolled through it. The provided body keeps
    /// nothing.
    fn bind_invitation_email(
        &self,
        digest: [u8; 32],
        account: AccountId,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (digest, account);
        std::future::ready(Ok(()))
    }

    /// Sends the email proof `token` of recovery case `case` to the login
    /// email of `account` through the cell's proof mail port. The provided
    /// body fails closed.
    fn send_recovery_proof(
        &self,
        account: AccountId,
        case: [u8; 16],
        token: [u8; 32],
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (account, case, token);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// The decoy of one storing step of a recovery request for an address
    /// that holds no account, or whose case cannot open (L12, issue 6).
    /// `step` 0 stands for [`Backend::execute`], 1 for
    /// [`Backend::put_token`] and 2 for [`Backend::send_recovery_proof`].
    /// It does the read side of that step and writes and sends nothing, so
    /// a known and an unknown address take the same steps. The provided
    /// body does nothing.
    fn recovery_decoy(
        &self,
        token: [u8; 32],
        step: u8,
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (token, step);
        std::future::ready(Ok(()))
    }

    /// Sends the one-time enrolment token `token` of recovery case `case`
    /// to the login email of `account` through the cell's proof mail port.
    /// The provided body fails closed.
    fn send_recovery_enrolment(
        &self,
        account: AccountId,
        case: [u8; 16],
        token: [u8; 32],
    ) -> impl Future<Output = Result<(), BackendFault>> + Send {
        let _ = (account, case, token);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// The cell's deployment mode, which picks the recovery path. `None`
    /// fails the recovery request closed.
    fn deployment(&self) -> Option<fstp_auth::recovery::Deployment> {
        None
    }

    /// The pinned control-plane key of operator tickets (design section
    /// 8.5), encoded. `None` refuses every ticket.
    fn operator_key(&self) -> Option<Vec<u8>> {
        None
    }

    /// Keeps the verified operator ticket `bytes` of case `case` and
    /// records its use (issue 6 L11). `false` when the case holds one
    /// already or the ticket was used before. The provided body fails
    /// closed.
    fn put_operator_ticket(
        &self,
        case: [u8; 16],
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<bool, BackendFault>> + Send {
        let _ = (case, bytes);
        std::future::ready(Err(BackendFault::Unavailable))
    }

    /// The operator ticket kept for case `case`, if any.
    fn operator_ticket(
        &self,
        case: [u8; 16],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, BackendFault>> + Send {
        let _ = case;
        std::future::ready(Ok(None))
    }

    /// When step-up `id` was asserted: the instant of its `StepUpGranted`
    /// entry.
    fn stepup_asserted_at(
        &self,
        id: [u8; 16],
    ) -> impl Future<Output = Result<Option<Timestamp>, BackendFault>> + Send;

    /// Every anchor of the cell's chain, in chain order.
    fn anchors(&self) -> impl Future<Output = Result<Vec<AnchorRow>, BackendFault>> + Send;

    /// Every erasure-log entry, in request order.
    fn erasures(&self) -> impl Future<Output = Result<Vec<ErasureRow>, BackendFault>> + Send;
}

/// The rows of the erasure log in `state` (ADR-007 section "Built by lane
/// L33"), oldest request first. A completion is the destruction of the
/// key's root epoch once recorded. A text's programme is not recorded, so
/// each row is tenant-wide.
pub(crate) fn log_rows(state: &fstp_cell_core::CellState) -> Vec<ErasureRow> {
    crate::tasks::erasure::erasure_log(state)
        .into_iter()
        .map(|(text, e)| ErasureRow {
            text,
            requested_at: e.requested_at.micros(),
            completed_at: e.destroyed_at.or(e.completed_at).map(|t| t.micros()),
            cause: e.cause,
            programme: None,
        })
        .collect()
}
