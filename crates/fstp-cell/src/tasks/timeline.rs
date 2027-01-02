//! The timeline: the system commands due at an instant (design sections
//! 5.1 and 8.2, I-23, I-77).
//!
//! At each tick the timeline reads the engine's state and issues, under
//! the system task `Timeline`:
//!
//! 1. `EndSessionsAtBindingEnd { account }` for each account with a
//!    scheduled binding end that is due and not yet recorded. The gate
//!    already refuses those sessions from the end instant on (design
//!    section 5.4 step 2). The record makes the end visible.
//! 2. The M2 System commands that `fstp_domain::due` lists at the tick,
//!    such as `EndScheduledRole`.
//!    The four sweep kinds are left to step 3.
//!    It also issues `AbandonRerun` for each re-run in flight for
//!    `RERUN_TIMEOUT_US` (issue 6 M3). Before its first tick, the task
//!    abandons every re-run in flight, since a cell start leaves no run
//!    alive ([`abandon_reruns_at_start`]).
//! 3. The timeline engine (`fstp_timeline`, M6 design section 4): the plan
//!    that schedules and cancels events, then one entry per due event,
//!    with its `EventFired` record, its outbox rows and its System
//!    command. A firing is bound to its event id, so a repeat is a
//!    duplicate.
//!
//! Each command runs under a system command id bound to its occurrence
//! (I-23, ADR-007):
//!
//! - A session end is bound to its account and end instant. While that
//!   end stays due, every tick issues the same id, so the store reports
//!   a repeat as a duplicate and the end is committed once.
//! - An M2 System command can come due again for the same subject. A
//!   proposal deferred from STAGE2 re-enters STAGE2 in the next call, and
//!   its P-07 window can elapse again (state-machine NOTE 5 and NOTE 8).
//!   So its id is bound to how many earlier occurrences of the same
//!   command the ledger holds: the id of occurrence `k` hashes `k`, and
//!   the timeline issues the first `k` whose id is not committed. A
//!   command `fstp_domain::due` lists is enabled, and its commit disables
//!   it, so occurrence `k` is committed at most once. A restart replays
//!   the same committed ids and derives the same id for the same
//!   occurrence. A retry of an occurrence whose commit the engine has
//!   not folded yet reuses its id, so the store answers it as a
//!   duplicate.
//!
//! `EndSessionsAtBindingEnd` names the sessions it ends from the live rows
//! of `auth.session`, an operational table that no ledger record holds
//! (design section 4.2, int3). The timeline reads them through a
//! [`SessionSource`] for the account, as a route reads its own. Without
//! rows the decider refuses the command as a missing input, and the next
//! tick tries again. The gate refuses those sessions from the end instant
//! on in any case (design section 5.4 step 2).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fstp_auth::SessionView;
use fstp_auth::session::SessionLogin;
use fstp_cell_core::driver::{Done, ExecError};
use fstp_cell_core::gate::{self, Action, Deny};
use fstp_cell_core::ops::OpsCommand;
use fstp_cell_core::timeline::{MessageBody, TimelineCommand};
use fstp_cell_core::{
    CellCommand, CellState, SessionRows, SystemTask, not_verified, system_command_id,
};
use fstp_domain::id::{AccountId, VaultEpoch};
use fstp_domain::time::Timestamp;
use fstp_rt::ShutdownSignal;
use fstp_rt::future::{Either, race};

use super::Clock;
use crate::engine::{CellEngine, EngineError};
use crate::routes::backend::{Backend, SessionRow};

/// The future of [`SessionSource::sessions_of`].
pub type RowsFuture<'a> = Pin<Box<dyn Future<Output = Option<SessionRows>> + Send + 'a>>;

/// Where the timeline reads the live session rows of an account for
/// `EndSessionsAtBindingEnd` (design sections 4.2 and 5.1).
pub trait SessionSource: Send + Sync {
    /// The session rows of `account`, or `None` when they cannot be read
    /// now. Rows are data, not proof: the decider uses only those of
    /// `account` that started before a due end and that the ledger has
    /// not ended.
    fn sessions_of(&self, account: AccountId) -> RowsFuture<'_>;
}

/// A source that never has rows. The decider then refuses
/// `EndSessionsAtBindingEnd` as a missing input.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSessions;

impl SessionSource for NoSessions {
    fn sessions_of(&self, _account: AccountId) -> RowsFuture<'_> {
        Box::pin(std::future::ready(None))
    }
}

/// A source set once after start: the cell's route backend exists only
/// after the engine started (`crate::process`). Until it is set, it has
/// no rows.
#[derive(Clone, Default)]
pub struct SessionSlot(Arc<OnceLock<Arc<dyn SessionSource>>>);

impl SessionSlot {
    /// An empty slot.
    pub fn new() -> SessionSlot {
        SessionSlot::default()
    }

    /// Sets the source. A second call leaves the first source in place
    /// and returns `false`.
    pub fn set(&self, source: Arc<dyn SessionSource>) -> bool {
        self.0.set(source).is_ok()
    }
}

impl std::fmt::Debug for SessionSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSlot")
            .field("set", &self.0.get().is_some())
            .finish()
    }
}

impl SessionSource for SessionSlot {
    fn sessions_of(&self, account: AccountId) -> RowsFuture<'_> {
        match self.0.get() {
            Some(source) => source.sessions_of(account),
            None => Box::pin(std::future::ready(None)),
        }
    }
}

/// The rows of a route backend, read through [`Backend::sessions_of`].
#[derive(Clone, Debug)]
pub struct BackendSessions<B>(pub Arc<B>);

impl<B: Backend> SessionSource for BackendSessions<B> {
    fn sessions_of(&self, account: AccountId) -> RowsFuture<'_> {
        Box::pin(async move {
            let rows = self.0.sessions_of(account).await.ok()?;
            Some(session_rows(&rows))
        })
    }
}

/// The session rows `rows` as the decider reads them, with the credential
/// each passkey session logged in with.
pub fn session_rows(rows: &[SessionRow]) -> SessionRows {
    let live = rows
        .iter()
        .map(|r| SessionView {
            id: r.id,
            account: r.account,
            method: r.method,
            started: r.started,
            last_used: r.last_used,
        })
        .collect();
    let logins = rows
        .iter()
        .filter_map(|r| {
            r.credential.as_ref().map(|c| SessionLogin {
                session: r.id,
                credential: c.clone(),
            })
        })
        .collect();
    SessionRows::new(live, logins)
}

/// The domain label of timeline command ids.
pub const ID_LABEL: &[u8] = b"fstp-timeline-v1";

/// How often the timeline looks for due commands.
pub const TICK: Duration = Duration::from_secs(1);

/// The first wait before an ask that got no answer is tried again. Each
/// further failure doubles the wait, up to [`VERIFY_MAX_WAIT`].
pub const VERIFY_FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest wait before an ask that got no answer is tried again. The
/// vault may have logged it all the same (I-24).
pub const VERIFY_MAX_WAIT: Duration = Duration::from_secs(60);

/// How long a "no" stands while the vault's epoch does not change.
pub const VERIFY_FALLBACK: Duration = Duration::from_secs(86_400);

/// How the last ask about one open verification request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastAsk {
    /// The vault said no.
    No {
        /// The vault's epoch, read before the ask.
        epoch: VaultEpoch,
        /// The instant of the ask, in µs.
        at: i64,
    },
    /// No answer came.
    Failed {
        /// The vault's epoch, read before the ask.
        epoch: VaultEpoch,
        /// When to ask again, in µs.
        next: i64,
        /// The wait that led to `next`, in µs.
        wait: i64,
    },
}

/// When each open verification request is asked about (ADR-026 record of
/// lane L24, row "Open request"). Every ask is logged and anchored in the
/// vault (I-24), so a request is asked about only when the answer can have
/// changed. A cell start begins empty, so it asks about every open request
/// once.
#[derive(Debug, Default)]
pub struct VerifyPolls {
    last: BTreeMap<AccountId, LastAsk>,
}

impl VerifyPolls {
    /// No request asked about yet.
    #[must_use]
    pub fn new() -> VerifyPolls {
        VerifyPolls::default()
    }

    /// Forgets every request that is not in `open`.
    fn retain(&mut self, open: &BTreeSet<AccountId>) {
        self.last.retain(|a, _| open.contains(a));
    }

    /// Whether to ask about `account` at `now`, with the vault at `epoch`.
    /// A request never asked about is due. After a "no" it is due once the
    /// epoch differs, lower included, since a restored vault goes back, and
    /// after [`VERIFY_FALLBACK`] in any case. After a failure it is due once
    /// the epoch differs, and at the end of its wait.
    fn is_due(&self, account: AccountId, epoch: VaultEpoch, now: i64) -> bool {
        match self.last.get(&account) {
            None => true,
            Some(LastAsk::No { epoch: seen, at }) => {
                *seen != epoch || now.saturating_sub(*at) >= wait_us(VERIFY_FALLBACK)
            }
            Some(LastAsk::Failed {
                epoch: seen, next, ..
            }) => *seen != epoch || now >= *next,
        }
    }

    /// Keeps the vault's "no" to an ask at `now`. `epoch` was read before
    /// the ask: one read after it could hide a change the answer missed.
    fn said_no(&mut self, account: AccountId, epoch: VaultEpoch, now: i64) {
        self.last.insert(account, LastAsk::No { epoch, at: now });
    }

    /// Keeps that an ask at `now` got no answer. `epoch` was read before
    /// the ask. The wait grows while the epoch stays the same.
    fn failed(&mut self, account: AccountId, epoch: VaultEpoch, now: i64) {
        let wait = match self.last.get(&account) {
            Some(LastAsk::Failed {
                epoch: seen, wait, ..
            }) if *seen == epoch => wait.saturating_mul(2).min(wait_us(VERIFY_MAX_WAIT)),
            Some(LastAsk::Failed { .. } | LastAsk::No { .. }) | None => wait_us(VERIFY_FIRST_WAIT),
        };
        let next = now.saturating_add(wait);
        self.last
            .insert(account, LastAsk::Failed { epoch, next, wait });
    }

    /// Forgets `account`, whose request closed. A later request of the same
    /// account is then a new one.
    fn closed(&mut self, account: AccountId) {
        self.last.remove(&account);
    }
}

/// `d` in µs, saturating.
fn wait_us(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

/// The system command id of occurrence `occurrence` of `cmd` in the cell
/// `cell`, bound to `instant` for a session end.
///
/// The id is an HMAC-SHA256 keyed by the cell id, as the vault-change
/// reaction ids are (`fstp_cell_core::reaction_command_id`, Daniel,
/// 2026-11-13). Two cells can hold the same due command, and the id is
/// stored in clear in each ledger, so an unkeyed id would link the two
/// tenants (I-20).
pub fn command_id(
    cell: [u8; 16],
    cmd: &CellCommand,
    instant: Option<Timestamp>,
    occurrence: u64,
) -> [u8; 16] {
    let mut msg = ID_LABEL.to_vec();
    msg.extend_from_slice(&fstp_ledger::Canonical::canonical(cmd));
    if let Some(t) = instant {
        msg.extend_from_slice(&t.micros().to_be_bytes());
    }
    msg.extend_from_slice(&occurrence.to_be_bytes());
    let digest = fstp_crypto::hmac_sha256(&cell, &msg);
    let mut suffix = [0u8; 8];
    for (d, s) in suffix.iter_mut().zip(digest.iter()) {
        *d = *s;
    }
    system_command_id(suffix)
}

/// The id of the next occurrence of `cmd` in the cell `cell`: the first
/// occurrence whose id `s` holds no commit under. Every committed occurrence holds one id, so
/// the search ends after at most as many steps as `s` has commits.
pub fn next_occurrence_id(cell: [u8; 16], s: &CellState, cmd: &CellCommand) -> [u8; 16] {
    let mut occurrence: u64 = 0;
    loop {
        let id = command_id(cell, cmd, None, occurrence);
        if s.committed(id).is_none() {
            return id;
        }
        match occurrence.checked_add(1) {
            Some(next) => occurrence = next,
            // Unreachable: no ledger holds 2^64 commits. The last id is
            // then committed, so the store answers a duplicate and
            // nothing is committed twice.
            None => return id,
        }
    }
}

/// The commands due at `now` in the cell `cell`, each with its id, in
/// issue order.
pub fn due_commands(cell: [u8; 16], s: &CellState, now: Timestamp) -> Vec<(CellCommand, [u8; 16])> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(AccountId, Timestamp)> = BTreeSet::new();
    for (_, b) in s.engine().core.roster().bindings() {
        let Some(end) = b.scheduled_end else {
            continue;
        };
        if end <= now && s.binding_end_due(b.account, now) && seen.insert((b.account, end)) {
            let cmd = CellCommand::Ops(OpsCommand::EndSessionsAtBindingEnd { account: b.account });
            let id = command_id(cell, &cmd, Some(end), 0);
            out.push((cmd, id));
        }
    }
    for core in fstp_domain::due(&s.engine().core, now) {
        let cmd = CellCommand::Engine(fstp_engine::Command::Core(core));
        let id = next_occurrence_id(cell, s, &cmd);
        out.push((cmd, id));
    }
    // Issue 6 M3: a re-run in flight for `RERUN_TIMEOUT_US` has a run that
    // died or hung. Its abandonment comes due once per re-run, and its
    // commit ends it, so the occurrence id commits it once.
    for f in fstp_engine::findings::stale_reruns(s.engine(), now) {
        let cmd = CellCommand::Engine(fstp_engine::Command::Finding(f));
        let id = next_occurrence_id(cell, s, &cmd);
        out.push((cmd, id));
    }
    out
}

/// What one issued command got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Issued {
    /// The gate refused to admit it.
    Denied(Deny),
    /// The engine ran it: a commit, a duplicate, or a refusal.
    Ran(Result<Done, EngineError>),
}

/// One command of a tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickItem {
    /// The command.
    pub command: CellCommand,
    /// Its id.
    pub id: [u8; 16],
    /// What it got.
    pub result: Issued,
}

/// Runs one tick at `now`: issues every due command in order, then the
/// timeline step ([`timeline_step`]). `EndSessionsAtBindingEnd` carries
/// the account's rows from `sessions`.
///
/// The four sweep kinds of `fstp_engine::sweep` are left out of the first
/// pass. The timeline fires each in one entry with its `EventFired`
/// record (M6 design section 4, D13), so the cell has one issuer of them.
pub async fn tick<S: SessionSource + ?Sized>(
    engine: &CellEngine,
    sessions: &S,
    now: Timestamp,
) -> Vec<TickItem> {
    let mut out = tick_scheduled(engine, sessions, now).await;
    out.extend(close_verification_requests(engine, now).await);
    out
}

/// [`tick`] for the timeline task: an open verification request is asked
/// about when `polls` says it is due, not at every tick.
///
/// While a request is open, each tick reads the vault's epoch, which the
/// vault does not log. A changed epoch makes every open request due, and
/// the command that asks first makes the cell react to the change (NOTE 4).
/// So an idle cell takes a vault change in at its next tick. While the
/// epoch cannot be read, nothing is asked.
pub async fn tick_polled<S: SessionSource + ?Sized>(
    engine: &CellEngine,
    sessions: &S,
    polls: &mut VerifyPolls,
    now: Timestamp,
) -> Vec<TickItem> {
    let mut out = tick_scheduled(engine, sessions, now).await;
    let open: BTreeSet<AccountId> = engine.state().verification_requests().collect();
    polls.retain(&open);
    if open.is_empty() {
        return out;
    }
    // Read before the asks, never after them ([`VerifyPolls::said_no`]).
    let Ok(epoch) = engine.vault_epoch().await else {
        return out;
    };
    for account in open {
        if !polls.is_due(account, epoch, now.micros()) {
            continue;
        }
        let item = close_verification_request(engine, account, now).await;
        match &item.result {
            Issued::Ran(Ok(_)) => polls.closed(account),
            Issued::Ran(Err(EngineError::Exec(ExecError::Refused(r))))
                if *r == not_verified() && engine.state().engine().epoch() >= epoch =>
            {
                polls.said_no(account, epoch, now.micros());
            }
            Issued::Ran(Err(_)) | Issued::Denied(_) => polls.failed(account, epoch, now.micros()),
        }
        out.push(item);
    }
    out
}

/// The due commands and the timeline step of a tick.
async fn tick_scheduled<S: SessionSource + ?Sized>(
    engine: &CellEngine,
    sessions: &S,
    now: Timestamp,
) -> Vec<TickItem> {
    let due = due_commands(engine.cell(), &engine.state(), now);
    let mut out = Vec::with_capacity(due.len());
    for (command, id) in due {
        if is_sweep(&command) {
            continue;
        }
        let rows = match &command {
            CellCommand::Ops(OpsCommand::EndSessionsAtBindingEnd { account }) => {
                sessions.sessions_of(*account).await
            }
            _ => None,
        };
        let result = issue_with(engine, command.clone(), id, Vec::new(), rows, now).await;
        out.push(TickItem {
            command,
            id,
            result,
        });
    }
    out.extend(timeline_step(engine, now).await);
    out
}

/// ADR-026 record of lane L24 (lead reading, 2026-11-22): asks the vault,
/// for each open verification request, whether the person is verified
/// (`CloseVerificationRequest` asks `IsVerified`), and closes the request
/// when it is. A refusal leaves the request open for the next tick. An
/// issued but unused ticket closes nothing.
pub async fn close_verification_requests(engine: &CellEngine, now: Timestamp) -> Vec<TickItem> {
    let accounts: Vec<AccountId> = engine.state().verification_requests().collect();
    let mut out = Vec::with_capacity(accounts.len());
    for account in accounts {
        out.push(close_verification_request(engine, account, now).await);
    }
    out
}

/// [`close_verification_requests`] for the request of `account` only.
async fn close_verification_request(
    engine: &CellEngine,
    account: AccountId,
    now: Timestamp,
) -> TickItem {
    let command = CellCommand::Release(
        fstp_cell_core::release::ReleaseCommand::CloseVerificationRequest { account },
    );
    let id = next_occurrence_id(engine.cell(), &engine.state(), &command);
    let result = issue(engine, command.clone(), id, Vec::new(), now).await;
    TickItem {
        command,
        id,
        result,
    }
}

/// Whether `c` is one of the four sweep kinds.
fn is_sweep(c: &CellCommand) -> bool {
    matches!(
        c,
        CellCommand::Engine(fstp_engine::Command::Core(core))
            if fstp_engine::sweep::kind_of(core).is_some()
    )
}

/// The timeline step of a tick (M6 design section 4): append the plan
/// that brings the scheduled set to the derived set, then fire each due
/// event in its own entry, with the bodies of its outbox rows. A firing
/// that is refused stays scheduled and is tried again at the next tick.
pub async fn timeline_step(engine: &CellEngine, now: Timestamp) -> Vec<TickItem> {
    let mut out = Vec::new();
    let plan = fstp_timeline::plan(&engine.state(), now);
    for chunk in plan.chunks(fstp_timeline::PLAN_CHUNK) {
        let cmd = TimelineCommand::Plan {
            records: chunk.to_vec(),
        };
        let id = fstp_timeline::command_id(engine.cell(), &cmd);
        let command = CellCommand::Timeline(cmd);
        let result = issue(engine, command.clone(), id, Vec::new(), now).await;
        out.push(TickItem {
            command,
            id,
            result,
        });
    }
    let state = engine.state();
    for event in fstp_timeline::due_events(state.timeline(), now) {
        let Some(f) = fstp_timeline::firing(&engine.state(), &event, now) else {
            continue;
        };
        let id = fstp_timeline::command_id(engine.cell(), &f.command);
        let command = CellCommand::Timeline(f.command);
        let result = issue(engine, command.clone(), id, f.bodies, now).await;
        out.push(TickItem {
            command,
            id,
            result,
        });
    }
    out
}

/// Admits `command` for the timeline task and runs it under `id`, with
/// the outbox bodies of a firing.
async fn issue(
    engine: &CellEngine,
    command: CellCommand,
    id: [u8; 16],
    bodies: Vec<MessageBody>,
    now: Timestamp,
) -> Issued {
    issue_with(engine, command, id, bodies, None, now).await
}

/// [`issue`] with the session rows `rows` of `EndSessionsAtBindingEnd`.
async fn issue_with(
    engine: &CellEngine,
    command: CellCommand,
    id: [u8; 16],
    bodies: Vec<MessageBody>,
    rows: Option<SessionRows>,
    now: Timestamp,
) -> Issued {
    let state = engine.state();
    let admitted = gate::admit_system(
        &state,
        Action::Command(command),
        SystemTask::Timeline,
        id,
        now,
    );
    let mut a = match admitted {
        Err(d) => return Issued::Denied(d),
        Ok(a) => a,
    };
    if let Some(rows) = rows {
        a = a.with_sessions(rows);
    }
    if !bodies.is_empty() {
        a = a.with_outbox(bodies);
    }
    Issued::Ran(engine.execute(a).await)
}

/// The clean-up of a cell start (issue 6 M3, I-10): `AbandonRerun` with
/// reason `CellStart` for every re-run in flight. A re-run runs in the cell
/// process, so none from before the start is alive, and its result would
/// never close it. Each is one ledger record and one audit chain row. The
/// re-run still counts toward `MAX_RERUNS`. [`run`] calls it once, before
/// its first tick.
pub async fn abandon_reruns_at_start(engine: &CellEngine, now: Timestamp) -> Vec<TickItem> {
    let state = engine.state();
    let mut out = Vec::new();
    for f in fstp_engine::findings::reruns_at_start(state.engine()) {
        let command = CellCommand::Engine(fstp_engine::Command::Finding(f));
        let id = next_occurrence_id(engine.cell(), &state, &command);
        let result = issue(engine, command.clone(), id, Vec::new(), now).await;
        out.push(TickItem {
            command,
            id,
            result,
        });
    }
    out
}

/// Runs the timeline every [`TICK`] until `stop` is triggered.
pub async fn run<C: Clock, S: SessionSource + ?Sized>(
    clock: &C,
    engine: &CellEngine,
    sessions: &S,
    stop: &ShutdownSignal,
) {
    let _ = abandon_reruns_at_start(engine, Timestamp::from_micros(clock.now())).await;
    let step = wait_us(TICK);
    let mut polls = VerifyPolls::new();
    loop {
        let now = clock.now();
        let _ = tick_polled(engine, sessions, &mut polls, Timestamp::from_micros(now)).await;
        let next = now.saturating_add(step);
        match race(stop.notified(), clock.sleep_until(next)).await {
            Either::Left(()) => return,
            Either::Right(()) => {}
        }
    }
}

#[cfg(test)]
mod verify_poll_tests {
    use super::*;

    const S: i64 = 1_000_000;
    const DAY: i64 = 86_400 * S;
    const A: AccountId = AccountId::from_raw(1);
    const B: AccountId = AccountId::from_raw(2);

    fn epoch(n: u64) -> VaultEpoch {
        VaultEpoch::from_raw(n)
    }

    #[test]
    fn adr026_a_no_stands_until_the_epoch_differs_or_a_day_passed() {
        let mut p = VerifyPolls::new();
        assert!(p.is_due(A, epoch(5), 0), "a new request");
        p.said_no(A, epoch(5), 0);
        assert!(!p.is_due(A, epoch(5), DAY - 1));
        assert!(p.is_due(A, epoch(5), DAY));
        assert!(p.is_due(A, epoch(6), 1));
        assert!(p.is_due(A, epoch(4), 1), "a restored vault");
        assert!(p.is_due(B, epoch(5), 1), "another new request");
    }

    #[test]
    fn adr026_failures_double_the_wait_up_to_a_minute() {
        let mut p = VerifyPolls::new();
        let mut now = 0;
        for wait in [1, 2, 4, 8, 16, 32, 60, 60] {
            p.failed(A, epoch(0), now);
            assert!(p.is_due(A, epoch(1), now), "a changed epoch ends the wait");
            assert!(!p.is_due(A, epoch(0), now + wait * S - 1));
            now += wait * S;
            assert!(p.is_due(A, epoch(0), now));
        }
        // An answer ends the run of failures.
        p.said_no(A, epoch(0), now);
        p.failed(A, epoch(0), now);
        p.failed(A, epoch(0), now);
        assert!(!p.is_due(A, epoch(0), now + S));
        // So does a changed epoch.
        p.failed(A, epoch(1), now);
        assert!(p.is_due(A, epoch(1), now + S));
    }

    #[test]
    fn adr026_a_closed_request_is_forgotten() {
        let mut p = VerifyPolls::new();
        p.said_no(A, epoch(0), 0);
        p.said_no(B, epoch(0), 0);
        p.closed(A);
        assert!(p.is_due(A, epoch(0), 1));
        assert!(!p.is_due(B, epoch(0), 1));
        p.retain(&BTreeSet::from([A]));
        assert!(p.is_due(B, epoch(0), 1));
    }
}
