//! Cell commands, records and state, the gate, the sans-IO driver, the
//! release rule and tenant records (M3 design section 5). Pure.
//!
//! `CellCommand` and `CellRecord` extend the M2 engine envelope. The M2
//! members `core` and `finding` decode through `fstp_engine::Record`
//! unchanged, so every M2 record keeps its exact bytes ([`codec`]).
//!
//! - [`queries`] and [`decide`] run a command. An M2 command goes to the
//!   M2 decider with the `Ctx` attestations read from the tenant fold
//!   ([`attest`]), never from request fields. The cell commands are
//!   decided in [`decide`] itself (design section 5.1).
//! - [`apply`] and [`replay`] fold the ledger ([`state`]).
//! - [`gate`] admits an action, and [`driver`] runs one admitted command.
//!
//! The auth member is encoded and decoded by `fstp_auth::codec`, so each
//! auth record and command has one spelling. The gate's session checks
//! call `fstp_auth` (lanes W2b and W2c, integrated).
//!
//! A command whose batch needs an input that only its route or task holds
//! takes it as [`RouteInputs`] ([`inputs`]): the live session rows, the
//! deployment mode, a new passkey the gate verified, or a verified
//! operator ticket. Without the input it is refused with the domain
//! refusal [`ROUTE_INPUT_MISSING`], and [`route_inputs`] names what an
//! auth command needs. A route-only auth command is admitted only through
//! a gate route admission that verifies its own proof. Those without one
//! yet fail closed (`gate::ROUTE_ADMISSION_SEAM`). With session rows, a
//! batch also records the `SessionEnded` reactions of design section 5.1.

#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::arithmetic_side_effects
)]

#[cfg(test)]
mod ceremony_tests;
pub mod codec;
pub mod creator;
mod decide;
pub mod driver;
pub mod gate;
pub mod inputs;
pub mod lifetimes;
pub mod ops;
pub mod release;
pub mod state;
pub mod tenant;
pub mod text;
pub mod timeline;

use fstp_domain::id::AccountId;
use fstp_domain::oracle::{Answers, Query};
use fstp_domain::time::Timestamp;
use fstp_ledger::{Entry, Seq};

pub use codec::{
    decode_cell_command, decode_cell_record, encode_cell_command, encode_cell_record,
    record_from_canonical_at, try_encode_cell_command,
};
pub use decide::{
    ADD_PASSKEY_PREFIX, ERASURE_CAUSES, RELEASE_STATES, ROUTE_INPUT_MISSING, RouteInput,
    WRITE_KIND_COUNTRY_STATED, WRITE_KIND_GUARDIAN_CONSENT, action_digest, add_passkey_digest,
    attest_at, decide_reaction, decide_reaction_with_inputs, not_verified, reaction_queries,
    route_inputs, self_grant_digest, stepup_id, try_action_digest, vault_changed,
    without_vault_outcomes,
};
pub use inputs::{ApiEffects, RouteInputs, SessionRows};
pub use state::CellState;
pub use state::{
    SYSTEM_PREFIX, is_reaction_command_id, is_system_command_id, reaction_command_id,
    system_command_id,
};

/// A command of a cell.
#[allow(
    clippy::large_enum_variant,
    reason = "the envelope keeps the M2 member unboxed, as fstp_engine::Command does"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CellCommand {
    /// An M2 engine command.
    Engine(fstp_engine::Command),
    /// Credentials, step-ups and recovery steps.
    Auth(fstp_auth::AuthCommand),
    /// Tenant admin grants, self-grant approval and the login policy.
    Tenant(tenant::TenantCommand),
    /// Text store writes and erasure requests.
    Text(text::TextCommand),
    /// Key operations from the erasure runner.
    Key(KeyCommand),
    /// Release and write tickets, and relationship records.
    Release(release::ReleaseCommand),
    /// Break-glass, operator tickets and scheduled session ends.
    Ops(ops::OpsCommand),
    /// Timeline schedules, cancels and firings (M6 design section 4).
    Timeline(timeline::TimelineCommand),
}

/// A record of a cell.
#[allow(
    clippy::large_enum_variant,
    reason = "the envelope keeps the M2 member unboxed, as fstp_engine::Record does"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CellRecord {
    /// An M2 engine record.
    Engine(fstp_engine::Record),
    /// An auth record.
    Auth(fstp_auth::AuthRecord),
    /// A tenant record.
    Tenant(tenant::TenantRecord),
    /// A text record.
    Text(text::TextRecord),
    /// A key record.
    Key(KeyRecord),
    /// A release record.
    Release(release::ReleaseRecord),
    /// An ops record.
    Ops(ops::OpsRecord),
    /// A timeline record (M6 design section 3.1).
    Timeline(timeline::TimelineRecord),
}

/// A key operation from the erasure runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCommand {
    /// Record a key operation.
    RecordKeyOp {
        /// The operation, canonical.
        op: Vec<u8>,
    },
    /// Record a destroyed root epoch with its custody receipt digest.
    RecordEpochDestroyed {
        /// The epoch.
        epoch: u64,
        /// The receipt digest.
        receipt: [u8; 32],
    },
    /// Record the erasure request of texts that the keystore keeps and no
    /// ledger record names, such as a replaced display name (ADR-007
    /// section "Built by lane L33"). The erasure runner issues it.
    RecordKeystoreErasure {
        /// The text references.
        ids: Vec<[u8; 16]>,
        /// The cause, as a closed code.
        cause: u16,
        /// The account that authorised the erasure.
        by: AccountId,
        /// What the texts held, as a closed code ([`KEYSTORE_ERASURE_KINDS`]).
        kind: u8,
        /// The text id of the reason a tenant admin stated, for a manual
        /// erasure (ADR-007, Daniel 2026-11-23, lane L39). The text itself
        /// lives in the text store under its own key.
        reason: Option<[u8; 16]>,
    },
    /// Record that the destruction of root epoch `epoch` completed the
    /// erasure of texts (ADR-007 section "Built by lane L33").
    RecordErasuresCompleted {
        /// The destroyed epoch.
        epoch: u64,
        /// The text references whose keys died with it.
        ids: Vec<[u8; 16]>,
    },
}

/// The kind of a text whose erasure the ledger names: a text the ledger
/// holds (ADR-007 section "Built by lane L33").
pub const ERASURE_KIND_LEDGER_TEXT: u8 = 1;
/// The kind of a replaced or cleared display name (SA-11, lane L33).
pub const ERASURE_KIND_DISPLAY_NAME: u8 = 2;
/// The kind of a document the blob store sealed, named by its data key id
/// (ADR-007 section "Built by lane L37").
pub const ERASURE_KIND_DOCUMENT: u8 = 3;
/// The kind of a proposal's workspace: every `workspace.drafts` row of one
/// proposal, under one key whose id is the proposal id (F-017, ADR-026
/// section "Written by the M10 fix lane").
pub const ERASURE_KIND_WORKSPACE: u8 = 4;
/// The kinds a [`KeyCommand::RecordKeystoreErasure`] may name.
pub const KEYSTORE_ERASURE_KINDS: [u8; 3] = [
    ERASURE_KIND_DISPLAY_NAME,
    ERASURE_KIND_DOCUMENT,
    ERASURE_KIND_WORKSPACE,
];

/// The authoriser a system cause names (ADR-007, Daniel 2026-11-23,
/// question 3; lane L39): the id whose bytes are `fstp:st:erasure` and a
/// zero byte. It lies in the system task namespace [`SYSTEM_PREFIX`].
pub const ERASURE_SYSTEM: AccountId =
    AccountId::from_raw(u128::from_be_bytes(*b"fstp:st:erasure\0"));

/// The causes the system may name as authoriser: retention expiry and a
/// completed verification (ADR-007 causes 1 and 4, lane L39).
pub const SYSTEM_ERASURE_CAUSES: [u16; 2] = [1, 4];

/// Whether `a` lies in the system task namespace, so names no account
/// (lane L39).
pub fn is_system_authoriser(a: AccountId) -> bool {
    a.raw().to_be_bytes().starts_with(&SYSTEM_PREFIX)
}

/// A key record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRecord {
    /// A key operation was recorded.
    KeyOpRecorded {
        /// The operation, canonical.
        op: Vec<u8>,
    },
    /// A root epoch was destroyed.
    EpochDestroyed {
        /// The epoch.
        epoch: u64,
        /// The receipt digest.
        receipt: [u8; 32],
    },
    /// The erasure of keystore texts was requested (lane L33).
    KeystoreErasureRequested {
        /// The text references.
        ids: Vec<[u8; 16]>,
        /// The cause, as a closed code.
        cause: u16,
        /// The account that authorised the erasure.
        by: AccountId,
        /// What the texts held.
        kind: u8,
        /// The text id of the stated reason, if any (lane L39).
        reason: Option<[u8; 16]>,
    },
    /// The destruction of root epoch `epoch` completed the erasure of
    /// texts (lane L33).
    ErasuresCompleted {
        /// The destroyed epoch.
        epoch: u64,
        /// The text references.
        ids: Vec<[u8; 16]>,
    },
}

/// The context a cell command runs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellCtx {
    /// The acting account.
    pub actor: AccountId,
    /// UTC microseconds.
    pub at: i64,
}

/// A system task of the cell: a caller that holds no session and acts
/// for no account (design sections 3.5 and 5.1).
///
/// Key records, scheduled session ends and the M2 commands that
/// `fstp_domain::due` lists come from system tasks only. An account
/// command never decides them, so no session can forge erasure evidence
/// or end a binding (I-24, I-81, ADR-007). A task's command runs under an
/// id in the namespace [`state::SYSTEM_PREFIX`], which no account may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SystemTask {
    /// The erasure runner (design section 3.5): `KeyCommand`.
    ErasureRunner,
    /// The timeline (design section 5.1, `fstp_domain::due`): the M2
    /// System commands due at an instant, with the actor
    /// `System(Timeline)`, and `EndSessionsAtBindingEnd`.
    Timeline,
    /// Provisioning (design section 9.2 step 10): the first tenant admin's
    /// `IssueFirstAdminInvitation`, with the cell's deployment mode.
    Provisioning,
    /// The contract port (M5 design section 4.1): the core `ContractFact`
    /// of a contract, with the actor `System(ContractPort)`. The engine's
    /// contract envelope composes the same command when a signature
    /// completes a version.
    ///
    /// Interim (lane F-CYCLE3): no contract signature route runs in the
    /// cell yet, so only a test world issues it, in process, through
    /// `fstp_cell::process::RunningCell::contract_fact`. No request handler
    /// reaches it, and claims built on it say so.
    ContractPort,
    /// The payment port of the checks runner (M5 design section 4.2): the
    /// core `RecordChecks` of a payment request, with the actor
    /// `System(PaymentPort)`.
    ///
    /// Since lane `m10/checks-runner` (ADR-026) the production cell's
    /// checks runner issues it (`fstp_cell::tasks::checks`). A test world
    /// with no forge client issues it in process, through
    /// `fstp_cell::process::RunningCell::payment_checks`. No request
    /// handler reaches it.
    PaymentPort,
    /// The login verifier (ADR-008 "Sign counts", issue 6 L10): the cell
    /// itself, when `fstp_webauthn` reports a sign-count regression at a
    /// login or a step-up. It issues `MarkCredentialSuspect` only. The
    /// route that saw the regression refuses the login or step-up as
    /// before, and the mark is a ledger record of the cell's own.
    LoginVerifier,
    /// The vault port of the cell (ADR-026 record of lane L24, decided by
    /// Daniel on 2026-11-22): `RequestVerification` only, after the API
    /// core admitted the person's own `me.begin_verification` or
    /// `people.begin_verification`.
    IdentityPort,
}

/// The context a system task's command runs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCtx {
    /// The task.
    pub task: SystemTask,
    /// UTC microseconds.
    pub at: i64,
}

/// Why a cell command was refused.
///
/// Every refusal of the cell is a domain refusal, with the rule and the
/// reason of `fstp_domain::refusal`, so a caller handles one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CellRefusal {
    /// The M2 domain or the cell refused.
    Domain(fstp_domain::Refusal),
    /// The command needs a record or an input that the sources do not
    /// define yet. It names what is missing and the lane that owns it.
    NotImplemented(&'static str),
}

/// Why the fold refused a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// The M2 fold or the cell fold refused, with the M2 error kinds.
    Engine(fstp_domain::FoldError),
    /// The fold met a record it cannot fold yet. It names the operation.
    NotImplemented(&'static str),
}

/// The attestations of `Ctx` for an M2 command, read only from the tenant
/// fold (design section 5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attestation {
    /// Whether the actor is a current tenant admin.
    pub tenant_admin: bool,
    /// Whether a second tenant admin approved this grant (SoD-07).
    pub second_tenant_admin: bool,
    /// Whether the grant binds a tenant admin.
    pub binds_tenant_admin: bool,
}

/// The vault queries a command needs.
pub fn queries(s: &CellState, c: &CellCommand, x: &CellCtx) -> Result<Vec<Query>, CellRefusal> {
    decide::queries_with(s, c, decide::Who::Account(x.actor), x.at, None)
}

/// Decides a command into records.
///
/// `CellCtx` carries no command id, so a self-grant decided here is never
/// approved under SoD-07. The driver decides with the caller's command id
/// ([`decide_with_id`]).
pub fn decide(
    s: &CellState,
    c: &CellCommand,
    x: &CellCtx,
    a: &Answers,
) -> Result<Vec<CellRecord>, CellRefusal> {
    decide::decide_with(
        s,
        c,
        decide::Who::Account(x.actor),
        x.at,
        None,
        None,
        &RouteInputs::none(),
        a,
    )
}

/// [`decide`] under the caller's command id, which the SoD-07 grant
/// digest names (design section 5.1).
pub fn decide_with_id(
    s: &CellState,
    c: &CellCommand,
    x: &CellCtx,
    command: [u8; 16],
    a: &Answers,
) -> Result<Vec<CellRecord>, CellRefusal> {
    decide::decide_with(
        s,
        c,
        decide::Who::Account(x.actor),
        x.at,
        Some(command),
        None,
        &RouteInputs::none(),
        a,
    )
}

/// [`decide_with_id`] with the route or task inputs `inputs`
/// ([`RouteInputs`]). A harness that writes the ledger itself passes the
/// session rows and the deployment mode here. A verified new passkey is
/// set only by the gate, so this path never registers one.
pub fn decide_with_inputs(
    s: &CellState,
    c: &CellCommand,
    x: &CellCtx,
    command: [u8; 16],
    inputs: &RouteInputs,
    a: &Answers,
) -> Result<Vec<CellRecord>, CellRefusal> {
    decide::decide_with(
        s,
        c,
        decide::Who::Account(x.actor),
        x.at,
        Some(command),
        None,
        inputs,
        a,
    )
}

/// [`decide_system`] with the task inputs `inputs`, such as the session
/// rows that `EndSessionsAtBindingEnd` ends ([`RouteInputs`]).
pub fn decide_system_with_inputs(
    s: &CellState,
    c: &CellCommand,
    x: &SystemCtx,
    command: [u8; 16],
    inputs: &RouteInputs,
    a: &Answers,
) -> Result<Vec<CellRecord>, CellRefusal> {
    decide::decide_with(
        s,
        c,
        decide::Who::System(x.task),
        x.at,
        Some(command),
        None,
        inputs,
        a,
    )
}

/// [`queries`] under the caller's command id.
pub fn queries_with_id(
    s: &CellState,
    c: &CellCommand,
    x: &CellCtx,
    command: [u8; 16],
) -> Result<Vec<Query>, CellRefusal> {
    decide::queries_with(s, c, decide::Who::Account(x.actor), x.at, Some(command))
}

/// The vault queries of a system task's command ([`SystemTask`]).
pub fn queries_system(
    s: &CellState,
    c: &CellCommand,
    x: &SystemCtx,
    command: [u8; 16],
) -> Result<Vec<Query>, CellRefusal> {
    decide::queries_with(s, c, decide::Who::System(x.task), x.at, Some(command))
}

/// Decides a system task's command under its command id. Each task
/// decides its own commands only, and refuses every other with
/// `WrongActor` ([`SystemTask`]).
pub fn decide_system(
    s: &CellState,
    c: &CellCommand,
    x: &SystemCtx,
    command: [u8; 16],
    a: &Answers,
) -> Result<Vec<CellRecord>, CellRefusal> {
    decide::decide_with(
        s,
        c,
        decide::Who::System(x.task),
        x.at,
        Some(command),
        None,
        &RouteInputs::none(),
        a,
    )
}

/// Folds one entry. The entry must follow the state's head, and its time
/// must not be earlier than the latest recorded time of any member.
pub fn apply(s: &mut CellState, e: &Entry<CellRecord>) -> Result<(), FoldError> {
    state::fold(s, e.seq, Timestamp::from_micros(e.at), e.command, &e.record)
}

/// Folds a ledger from genesis (I-23). Sequence numbers must run from 1
/// without gaps. A ledger whose last engine entry still owes a pairing,
/// such as an `ActivationApproved` without its `ProgrammeActivated`, is
/// refused as `fstp_engine::replay` refuses it (M4 design section 3.4,
/// D2e).
pub fn replay(entries: &[Entry<CellRecord>]) -> Result<CellState, FoldError> {
    let mut s = CellState::genesis();
    for e in entries {
        apply(&mut s, e)?;
    }
    state::check_engine_entry(&mut s)?;
    Ok(s)
}

/// The `Ctx` attestations for an M2 command, read only from the tenant
/// fold. Without a command id and an instant, no SoD-07 approval can be
/// matched, so `second_tenant_admin` is false here ([`attest_at`]).
///
/// Design section 5.1 gives an infallible function. The `Result` is kept
/// because the W1 suites call it so. It never refuses.
pub fn attest(
    s: &CellState,
    actor: AccountId,
    cmd: &fstp_engine::Command,
) -> Result<Attestation, CellRefusal> {
    Ok(decide::attestation(s, actor, cmd, None).public())
}

/// The sequence number one past `head`, or `None` at the end of the range.
pub(crate) fn next_seq(head: Seq) -> Option<Seq> {
    head.raw().checked_add(1).map(Seq::from_raw)
}
