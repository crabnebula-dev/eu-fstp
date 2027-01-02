//! When the timeline task asks the vault about an open verification
//! request (ADR-026 record of lane L24, row "Open request"). Every ask is
//! logged and anchored in the vault (I-24), so an open request must not
//! cost a row at every tick. The vault here is scripted. The rows a real
//! vault journals are counted in `fstp-celltest`
//! (`tests/adr026_open_request_vault_rows.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use fstp_cell::engine::{CellEngine, Unanchored, VAULT_TIMEOUT, VaultClient};
use fstp_cell::tasks::{Clock, SystemClock, timeline};
use fstp_cell_core::driver::VaultFault;
use fstp_cell_core::gate::{self, Action};
use fstp_cell_core::release::{ReleaseCommand, ReleaseRecord};
use fstp_cell_core::{CellCommand, CellRecord, SystemTask, system_command_id};
use fstp_domain::id::{AccountId, ContentDigest, VaultEpoch};
use fstp_domain::oracle::{Answer, Answers, Query};
use fstp_domain::time::Timestamp;
use fstp_ledger::{MemStore, RecordStore, Seq};
use fstp_rt::Shutdown;
use fstp_rt::tokio::TokioRuntime;

const CELL: [u8; 16] = [0xCE; 16];
const SECOND_US: i64 = 1_000_000;
const START: i64 = 1_800_000_000 * SECOND_US;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
const PERSON: AccountId = AccountId::from_raw(77);
const OTHER: AccountId = AccountId::from_raw(78);

/// What the vault of one run holds and saw. Instants are seconds from the
/// start.
#[derive(Default)]
struct VaultState {
    epoch: u64,
    verified: BTreeSet<AccountId>,
    /// Nothing answers: the vault is stopped.
    down: bool,
    /// Questions fail, while the epoch still reads.
    asks_fail: bool,
    /// A verification that lands right after the next answer.
    lands_after_answer: bool,
    /// Each `IsVerified` ask that reached the vault.
    asked: Vec<(i64, AccountId)>,
    /// Each acknowledged epoch.
    acked: Vec<(i64, u64)>,
}

/// What the clock and the vault of one run share.
#[derive(Default)]
struct Shared {
    now: AtomicI64,
    vault: Mutex<VaultState>,
}

impl Shared {
    fn second(&self) -> i64 {
        (self.now.load(Ordering::SeqCst) - START) / SECOND_US
    }
}

/// The vault, as the engine reaches it.
struct Vault(Arc<Shared>);

impl Vault {
    fn answers(&self, queries: &[Query]) -> Result<Answers, VaultFault> {
        let second = self.0.second();
        let mut v = self.0.vault.lock().unwrap();
        if v.down {
            return Err(VaultFault::Unavailable);
        }
        let mut out = Answers::new();
        for q in queries {
            let (holds, accounts) = match q {
                Query::IsVerified { account } => {
                    v.asked.push((second, *account));
                    (v.verified.contains(account), None)
                }
                Query::ChangedSince { .. } => (true, Some(BTreeSet::from([PERSON]))),
                other => panic!("an unexpected question: {other:?}"),
            };
            out.insert(
                q.clone(),
                Answer {
                    holds,
                    accounts: accounts.map(|a| a.into_iter().collect()),
                    epoch: VaultEpoch::from_raw(v.epoch),
                    digest: ContentDigest::from_bytes([0; 32]),
                },
            );
        }
        if v.asks_fail {
            return Err(VaultFault::Unavailable);
        }
        if std::mem::take(&mut v.lands_after_answer) {
            v.epoch += 1;
            v.verified.insert(PERSON);
        }
        Ok(out)
    }
}

impl VaultClient for Vault {
    fn epoch(&self) -> impl Future<Output = Result<VaultEpoch, VaultFault>> + Send {
        let v = self.0.vault.lock().unwrap();
        std::future::ready(if v.down {
            Err(VaultFault::Unavailable)
        } else {
            Ok(VaultEpoch::from_raw(v.epoch))
        })
    }

    fn ask(
        &self,
        queries: &[Query],
        _reaction_for: Option<VaultEpoch>,
        _at: Timestamp,
    ) -> impl Future<Output = Result<Answers, VaultFault>> + Send {
        std::future::ready(self.answers(queries))
    }

    fn ack(
        &self,
        epoch: VaultEpoch,
        _seq: Seq,
        _link: [u8; 32],
    ) -> impl Future<Output = Result<(), VaultFault>> + Send {
        let second = self.0.second();
        let mut v = self.0.vault.lock().unwrap();
        v.acked.push((second, epoch.raw()));
        std::future::ready(Ok(()))
    }
}

/// One thing that happens at a second of the run.
#[derive(Clone, Copy)]
enum Event {
    /// The vault changes.
    Vault(fn(&mut VaultState)),
    /// The account asks for a verification.
    Request(AccountId),
}

/// A clock that jumps to the end of each sleep and plays the script. The
/// task stops after `end`.
struct Jump {
    shared: Arc<Shared>,
    script: Vec<(i64, Event)>,
    end: i64,
    engine: CellEngine,
    shutdown: Arc<Shutdown>,
}

impl Clock for Jump {
    fn now(&self) -> i64 {
        self.shared.now.load(Ordering::SeqCst)
    }

    async fn sleep_until(&self, at: i64) {
        if at > START + self.end * SECOND_US {
            self.shutdown.trigger();
            std::future::pending::<()>().await;
        }
        self.shared.now.store(at, Ordering::SeqCst);
        let second = self.shared.second();
        for (_, event) in self.script.iter().filter(|(s, _)| *s == second) {
            match event {
                Event::Vault(change) => change(&mut self.shared.vault.lock().unwrap()),
                Event::Request(account) => request(&self.engine, *account, at).await,
            }
        }
    }
}

/// The identity port's command for a request of `account`.
async fn request(engine: &CellEngine, account: AccountId, at: i64) {
    let command = CellCommand::Release(ReleaseCommand::RequestVerification { account });
    let admitted = gate::admit_system(
        &engine.state(),
        Action::Command(command),
        SystemTask::IdentityPort,
        system_command_id([0x4E; 8]),
        Timestamp::from_micros(at),
    )
    .unwrap();
    engine.execute(admitted).await.unwrap();
}

/// What one run saw.
struct Outcome {
    asked: Vec<(i64, AccountId)>,
    acked: Vec<(i64, u64)>,
    open: Vec<AccountId>,
}

impl Outcome {
    /// The seconds of the asks, all about [`PERSON`].
    fn seconds(&self) -> Vec<i64> {
        assert!(self.asked.iter().all(|(_, a)| *a == PERSON));
        self.asked.iter().map(|(s, _)| *s).collect()
    }
}

/// Runs the timeline task for `seconds` in each of `starts` cell starts
/// over one store that holds an open request of [`PERSON`], with the vault
/// `vault`, and plays `script` in the last of them. Nothing but the
/// timeline task and the script uses the cell.
fn run_starts(
    starts: usize,
    seconds: i64,
    vault: VaultState,
    script: Vec<(i64, Event)>,
) -> Outcome {
    let rt = TokioRuntime::new_multi_thread(2).unwrap();
    let rt2 = rt.clone();
    rt.block_on(async move {
        let mut mem = MemStore::new();
        let head = RecordStore::head(&mem);
        let record = CellRecord::Release(ReleaseRecord::VerificationRequested { account: PERSON });
        RecordStore::append(&mut mem, head, START, [1; 16], vec![record]).unwrap();
        let shared = Arc::new(Shared {
            now: AtomicI64::new(START),
            vault: Mutex::new(vault),
        });
        let mut open = Vec::new();
        for start in 0..starts {
            shared.now.store(START, Ordering::SeqCst);
            let store = Unanchored::open(mem, CELL).await.unwrap();
            let shutdown = Arc::new(Shutdown::new());
            let (engine, task) =
                CellEngine::start(&rt2, store, Vault(Arc::clone(&shared)), &shutdown, 8)
                    .await
                    .unwrap();
            let clock = Jump {
                shared: Arc::clone(&shared),
                script: if start + 1 == starts {
                    script.clone()
                } else {
                    Vec::new()
                },
                end: seconds,
                engine: engine.clone(),
                shutdown: Arc::clone(&shutdown),
            };
            let stop = shutdown.signal();
            timeline::run(&clock, &engine, &timeline::NoSessions, &stop).await;
            drop(stop);
            open = engine.state().verification_requests().collect();
            drop((clock, engine));
            mem = task.await.unwrap().into_inner();
        }
        let v = shared.vault.lock().unwrap();
        Outcome {
            asked: v.asked.clone(),
            acked: v.acked.clone(),
            open,
        }
    })
}

/// [`run_starts`] with one start and a vault at epoch 0.
fn run(seconds: i64, script: Vec<(i64, Event)>) -> Outcome {
    run_starts(1, seconds, VaultState::default(), script)
}

/// I-24, ADR-026 row "Open request": an idle open request is asked about
/// once, and then not again for an hour.
#[test]
fn adr026_an_idle_open_request_is_not_asked_about_again_for_an_hour() {
    let o = run(HOUR, Vec::new());
    assert_eq!(o.open, [PERSON]);
    assert_eq!(o.seconds(), [0], "one ask costs one row in the vault");
}

/// ADR-026 row "Open request": a recorded verification moves the epoch,
/// and the tick that reads it closes the request. Nothing asks after that.
#[test]
fn adr026_a_recorded_verification_closes_the_request_at_the_next_tick() {
    let o = run(
        400,
        vec![(
            130,
            Event::Vault(|v| {
                v.epoch = 1;
                v.verified.insert(PERSON);
            }),
        )],
    );
    assert!(o.open.is_empty());
    assert_eq!(o.seconds(), [0, 130]);
}

/// ADR-026 row "Open request", ADR-004 row "Host command": the operator
/// records a verification while the vault is stopped. Nothing is asked
/// while it is down, and the first tick after it returns closes the
/// request.
#[test]
fn adr026_a_verification_recorded_while_the_vault_is_stopped_closes_the_request() {
    let o = run(
        400,
        vec![
            (50, Event::Vault(|v| v.down = true)),
            (
                290,
                Event::Vault(|v| {
                    v.down = false;
                    v.epoch = 1;
                    v.verified.insert(PERSON);
                }),
            ),
        ],
    );
    assert!(o.open.is_empty());
    assert_eq!(o.seconds(), [0, 290]);
}

/// ADR-026 row "Open request": the comparison is "differs". A vault
/// restored at a lower epoch is asked again, and so is its next change,
/// although both epochs are below the one the cell reacted to.
#[test]
fn adr026_a_restored_vault_with_a_lower_epoch_is_asked_again() {
    let vault = VaultState {
        epoch: 5,
        ..VaultState::default()
    };
    let o = run_starts(
        1,
        400,
        vault,
        vec![
            (100, Event::Vault(|v| v.epoch = 3)),
            (
                200,
                Event::Vault(|v| {
                    v.epoch = 4;
                    v.verified.insert(PERSON);
                }),
            ),
        ],
    );
    assert_eq!(o.seconds(), [0, 100, 200]);
    assert!(o.open.is_empty());
}

/// ADR-026 row "Open request": without any change of the epoch, a request
/// is asked about once a day, and that ask can close it.
#[test]
fn adr026_the_daily_fallback_asks_without_a_vault_change() {
    let o = run(
        2 * DAY + 10,
        vec![(
            DAY + 10,
            Event::Vault(|v| {
                v.verified.insert(PERSON);
            }),
        )],
    );
    assert_eq!(o.seconds(), [0, DAY, 2 * DAY]);
    assert!(o.open.is_empty());
}

/// ADR-026 row "Open request": each cell start asks once about an open
/// request.
#[test]
fn adr026_a_cell_restart_asks_once_about_an_open_request() {
    let o = run_starts(3, 300, VaultState::default(), Vec::new());
    assert_eq!(o.seconds(), [0, 0, 0]);
    assert_eq!(o.open, [PERSON]);
}

/// ADR-026 row "Open request": a new request is asked about at the tick
/// after it was made, and the older one is left alone.
#[test]
fn adr026_a_new_request_is_asked_about_at_its_next_tick() {
    let o = run(300, vec![(40, Event::Request(OTHER))]);
    assert_eq!(o.asked, [(0, PERSON), (40, OTHER)]);
    assert_eq!(o.open, [PERSON, OTHER]);
}

/// ADR-026 row "Open request": a verification that lands between the
/// answer and the end of the ask is not missed. The epoch kept with the
/// "no" is the one read before the ask.
#[test]
fn adr026_a_change_during_the_ask_is_asked_about_at_the_next_tick() {
    let vault = VaultState {
        lands_after_answer: true,
        ..VaultState::default()
    };
    let o = run_starts(1, 300, vault, Vec::new());
    assert_eq!(o.seconds(), [0, 1]);
    assert!(o.open.is_empty());
}

/// ADR-026 row "Open request": an ask without an answer is no "no". It is
/// tried again with a growing wait, at most 60 s, until one is answered.
#[test]
fn adr026_a_failed_ask_is_tried_again_with_a_growing_wait() {
    let vault = VaultState {
        asks_fail: true,
        ..VaultState::default()
    };
    let o = run_starts(
        1,
        600,
        vault,
        vec![(200, Event::Vault(|v| v.asks_fail = false))],
    );
    assert_eq!(o.seconds(), [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]);
    assert_eq!(o.open, [PERSON]);
}

/// ADR-026 row "Open request": a changed epoch ends the wait after a
/// failed ask, so a verification recorded during the wait still closes the
/// request at the next tick.
#[test]
fn adr026_a_changed_epoch_ends_the_wait_after_a_failed_ask() {
    let vault = VaultState {
        asks_fail: true,
        ..VaultState::default()
    };
    let recorded = Event::Vault(|v| {
        v.asks_fail = false;
        v.epoch = 1;
        v.verified.insert(PERSON);
    });
    let o = run_starts(1, 600, vault, vec![(200, recorded)]);
    assert_eq!(o.seconds(), [0, 1, 3, 7, 15, 31, 63, 123, 183, 200]);
    assert!(o.open.is_empty());
}

/// A vault that says no once and hangs from then on. The idle task's next
/// call is its own read of the epoch, which triggers the cell's shutdown.
struct HangsAfterNo {
    shutdown: Arc<Shutdown>,
    said_no: AtomicBool,
}

impl VaultClient for HangsAfterNo {
    async fn epoch(&self) -> Result<VaultEpoch, VaultFault> {
        if self.said_no.load(Ordering::SeqCst) {
            self.shutdown.trigger();
            std::future::pending::<()>().await;
        }
        Ok(VaultEpoch::from_raw(0))
    }

    async fn ask(
        &self,
        queries: &[Query],
        _reaction_for: Option<VaultEpoch>,
        _at: Timestamp,
    ) -> Result<Answers, VaultFault> {
        self.said_no.store(true, Ordering::SeqCst);
        let mut out = Answers::new();
        for q in queries {
            let answer = Answer {
                holds: false,
                accounts: None,
                epoch: VaultEpoch::from_raw(0),
                digest: ContentDigest::from_bytes([0; 32]),
            };
            out.insert(q.clone(), answer);
        }
        Ok(out)
    }

    async fn ack(&self, _: VaultEpoch, _: Seq, _: [u8; 32]) -> Result<(), VaultFault> {
        panic!("no change to acknowledge")
    }
}

/// ADR-026 row "Open request": the task reads the epoch at each tick, so
/// a vault that hangs must not hold the cell's stop up until the bound of
/// the call.
#[test]
fn adr026_a_hung_vault_does_not_hold_up_the_stop() {
    let rt = TokioRuntime::new_multi_thread(2).unwrap();
    let rt2 = rt.clone();
    let took = rt.block_on(async move {
        let mut mem = MemStore::new();
        let head = RecordStore::head(&mem);
        let record = CellRecord::Release(ReleaseRecord::VerificationRequested { account: PERSON });
        // The task runs on the system clock, so the request lies in its past.
        RecordStore::append(&mut mem, head, SECOND_US, [1; 16], vec![record]).unwrap();
        let store = Unanchored::open(mem, CELL).await.unwrap();
        let shutdown = Arc::new(Shutdown::new());
        let vault = HangsAfterNo {
            shutdown: Arc::clone(&shutdown),
            said_no: AtomicBool::new(false),
        };
        let (engine, _task) = CellEngine::start(&rt2, store, vault, &shutdown, 8)
            .await
            .unwrap();
        let stop = shutdown.signal();
        let started = std::time::Instant::now();
        let clock = SystemClock::new(rt2.clone());
        let task = timeline::run(&clock, &engine, &timeline::NoSessions, &stop);
        fstp_rt::timeout(&rt2, 3 * VAULT_TIMEOUT, task)
            .await
            .unwrap();
        started.elapsed()
    });
    assert!(took < VAULT_TIMEOUT, "the stop waited for the vault");
}

/// NOTE 4, ADR-026 row "Open request": with no request traffic, a cell
/// with an open request reacts to a changed epoch and acknowledges it at
/// the tick that reads it, one [`timeline::TICK`] at most after the change.
#[test]
fn adr026_an_idle_cell_reacts_to_a_changed_epoch_within_one_tick() {
    let o = run(HOUR, vec![(1_800, Event::Vault(|v| v.epoch = 1))]);
    assert_eq!(timeline::TICK.as_secs(), 1);
    assert_eq!(o.acked, [(1_800, 1)]);
    assert_eq!(o.seconds(), [0, 1_800]);
    assert_eq!(o.open, [PERSON]);
}
