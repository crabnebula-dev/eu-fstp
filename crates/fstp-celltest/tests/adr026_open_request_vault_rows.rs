//! How many rows an open verification request costs the vault (I-24,
//! ADR-026 record of lane L24, row "Open request").
//!
//! The cell's timeline task runs over the in-memory store against the
//! vault's own state machine, `fstp_vault::origin::Vault`. The vault
//! service commits one chain row and one anchor for each call that leaves
//! a journal, and none for a call that leaves none
//! (`fstp_vault::service`). So the calls with a journal are the rows. The
//! clock is simulated. Every account is synthetic.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use fstp_cell::engine::{CellEngine, Unanchored, VaultClient};
use fstp_cell::tasks::{Clock, timeline};
use fstp_cell::vault::{query_digest, wire_query};
use fstp_cell_core::CellRecord;
use fstp_cell_core::driver::VaultFault;
use fstp_cell_core::release::ReleaseRecord;
use fstp_domain::id::{AccountId, VaultEpoch};
use fstp_domain::oracle::{Answer, Answers, Query};
use fstp_domain::time::Timestamp;
use fstp_ledger::{MemStore, RecordStore, Seq};
use fstp_rt::Shutdown;
use fstp_rt::tokio::TokioRuntime;
use fstp_vault::origin::{JournalEntry, OPERATOR_VERIFIER, Vault};
use fstp_vault_core::fact::{Check, DocumentType, Fact, VerificationMethod, VerificationRecord};
use fstp_vault_proto::{VaultRequest, VaultResponse, WireAccount, WireQuery};

const CELL: [u8; 16] = [0xCE; 16];
const SECOND_US: i64 = 1_000_000;
const START: i64 = 1_800_000_000 * SECOND_US;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
const PERSON: AccountId = AccountId::from_raw(77);
/// The staff member who records verifications.
const RECORDER: WireAccount = WireAccount(9);

/// What a row of the vault's chain records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    /// An `IsVerified` ask.
    AskedVerified,
    /// Another ask of the cell.
    AskedOther,
    /// An acknowledgement of the cell.
    Acked,
}

/// A running or stopped vault, and the rows its calls committed.
struct Service {
    vault: Vault,
    stopped: bool,
    /// The second of each row a call of the cell committed.
    rows: Vec<(i64, Row)>,
}

impl Service {
    /// Takes one call of the cell, as the vault service does.
    fn call(&mut self, req: &VaultRequest, now: i64) -> Result<VaultResponse, VaultFault> {
        if self.stopped {
            return Err(VaultFault::Unavailable);
        }
        let response = self.vault.internal(req, now);
        let journal = self.vault.take_journal();
        if !journal.is_empty() {
            let verified = |e: &JournalEntry| {
                matches!(e, JournalEntry::Asked { query, .. }
                    if *query == wire_query(&Query::IsVerified { account: PERSON }).unwrap())
            };
            let row = match req {
                VaultRequest::Ack { .. } => Row::Acked,
                _ if journal.iter().any(verified) => Row::AskedVerified,
                _ => Row::AskedOther,
            };
            self.rows.push(((now - START) / SECOND_US, row));
        }
        Ok(response)
    }

    /// Records a verification of [`PERSON`] by `verifier`. Its own row is
    /// the recorder's, not the cell's, so it is not counted.
    fn verify(&mut self, verifier: WireAccount, now: i64) {
        let record = VerificationRecord {
            method: VerificationMethod::Manual,
            document_type: DocumentType::Passport,
            checks: BTreeSet::from([Check::PhotoMatch]),
            at: now,
            verifier,
        };
        let fact = self
            .vault
            .verification_fact(verifier, WireAccount(PERSON.raw()), record, [7; 32])
            .unwrap();
        self.vault.take_fact(fact, now).unwrap();
        self.vault.take_journal();
    }

    /// Records a fact about two other accounts.
    fn unrelated(&mut self, n: u128, now: i64) {
        let fact = Fact::Relationship {
            a: WireAccount(1_000 + n),
            b: WireAccount(5_000 + n),
        };
        self.vault.take_fact(fact, now).unwrap();
        self.vault.take_journal();
    }
}

/// What the clock and the vault of one run share.
struct Shared {
    now: AtomicI64,
    service: Mutex<Service>,
}

/// The vault, as the engine reaches it.
struct Client(Arc<Shared>);

impl Client {
    fn call(&self, req: &VaultRequest) -> Result<VaultResponse, VaultFault> {
        let now = self.0.now.load(Ordering::SeqCst);
        self.0.service.lock().unwrap().call(req, now)
    }

    fn answers(
        &self,
        queries: &[Query],
        reaction_for: Option<VaultEpoch>,
        at: Timestamp,
    ) -> Result<Answers, VaultFault> {
        let wire: Vec<WireQuery> = queries.iter().map(|q| wire_query(q).unwrap()).collect();
        let req = VaultRequest::Ask {
            at: u64::try_from(at.micros()).unwrap(),
            reaction_for: reaction_for.map(VaultEpoch::raw),
            queries: wire.clone(),
        };
        let VaultResponse::Answers(answers) = self.call(&req)? else {
            return Err(VaultFault::Refused);
        };
        let mut out = Answers::new();
        for ((q, w), a) in queries.iter().zip(&wire).zip(answers) {
            let answer = Answer {
                holds: a.holds,
                accounts: a
                    .accounts
                    .map(|v| v.into_iter().map(|x| AccountId::from_raw(x.0)).collect()),
                epoch: VaultEpoch::from_raw(a.epoch),
                digest: query_digest(w),
            };
            out.insert(q.clone(), answer);
        }
        Ok(out)
    }
}

impl VaultClient for Client {
    fn epoch(&self) -> impl Future<Output = Result<VaultEpoch, VaultFault>> + Send {
        std::future::ready(match self.call(&VaultRequest::Epoch) {
            Ok(VaultResponse::Epoch(e)) => Ok(VaultEpoch::from_raw(e)),
            Ok(_) => Err(VaultFault::Refused),
            Err(e) => Err(e),
        })
    }

    fn ask(
        &self,
        queries: &[Query],
        reaction_for: Option<VaultEpoch>,
        at: Timestamp,
    ) -> impl Future<Output = Result<Answers, VaultFault>> + Send {
        std::future::ready(self.answers(queries, reaction_for, at))
    }

    fn ack(
        &self,
        epoch: VaultEpoch,
        seq: Seq,
        link: [u8; 32],
    ) -> impl Future<Output = Result<(), VaultFault>> + Send {
        let req = VaultRequest::Ack {
            epoch: epoch.raw(),
            ledger_seq: seq.raw(),
            link,
        };
        std::future::ready(match self.call(&req) {
            Ok(VaultResponse::Acked) => Ok(()),
            Ok(_) => Err(VaultFault::Refused),
            Err(e) => Err(e),
        })
    }
}

/// What the script does at each second of a run.
type Script = Box<dyn FnMut(i64, &mut Service, i64) + Send>;

/// A clock that jumps to the end of each sleep and plays the script.
struct Jump {
    shared: Arc<Shared>,
    script: Mutex<Script>,
    end: i64,
    shutdown: Arc<Shutdown>,
}

impl Clock for Jump {
    fn now(&self) -> i64 {
        self.shared.now.load(Ordering::SeqCst)
    }

    async fn sleep_until(&self, at: i64) {
        let second = (at - START) / SECOND_US;
        if second >= self.end {
            self.shutdown.trigger();
            std::future::pending::<()>().await;
        }
        self.shared.now.store(at, Ordering::SeqCst);
        let mut service = self.shared.service.lock().unwrap();
        (self.script.lock().unwrap())(second, &mut service, at);
    }
}

/// Runs the timeline task for the seconds 0 to `seconds`, the last one
/// left out, over a cell with one open request of [`PERSON`] and no other
/// traffic. Gives the rows its calls committed in the vault and whether
/// the request is still open.
fn run(
    seconds: i64,
    script: impl FnMut(i64, &mut Service, i64) + Send + 'static,
) -> (Vec<(i64, Row)>, bool) {
    let rt = TokioRuntime::new_multi_thread(2).unwrap();
    let rt2 = rt.clone();
    rt.block_on(async move {
        let mut mem = MemStore::new();
        let head = RecordStore::head(&mem);
        let record = CellRecord::Release(ReleaseRecord::VerificationRequested { account: PERSON });
        RecordStore::append(&mut mem, head, START, [1; 16], vec![record]).unwrap();
        let store = Unanchored::open(mem, CELL).await.unwrap();
        let shared = Arc::new(Shared {
            now: AtomicI64::new(START),
            service: Mutex::new(Service {
                vault: Vault::new(CELL, &[[3; 32]]).unwrap(),
                stopped: false,
                rows: Vec::new(),
            }),
        });
        let shutdown = Arc::new(Shutdown::new());
        let (engine, _task) =
            CellEngine::start(&rt2, store, Client(Arc::clone(&shared)), &shutdown, 8)
                .await
                .unwrap();
        let clock = Jump {
            shared: Arc::clone(&shared),
            script: Mutex::new(Box::new(script)),
            end: seconds,
            shutdown: Arc::clone(&shutdown),
        };
        let stop = shutdown.signal();
        timeline::run(&clock, &engine, &timeline::NoSessions, &stop).await;
        let rows = shared.service.lock().unwrap().rows.clone();
        (rows, engine.state().verification_requested(PERSON))
    })
}

/// The seconds of the `IsVerified` rows of `rows`.
fn asked(rows: &[(i64, Row)]) -> Vec<i64> {
    rows.iter()
        .filter(|(_, r)| *r == Row::AskedVerified)
        .map(|(s, _)| *s)
        .collect()
}

/// I-24, ADR-026 row "Open request": after its first ask, an idle open
/// request adds no vault row for an hour, and one row a day in all.
#[test]
fn i24_an_idle_open_request_costs_one_vault_row_a_day() {
    let (rows, open) = run(HOUR, |_, _, _| {});
    assert!(open);
    assert_eq!(rows, [(0, Row::AskedVerified)]);
    let (rows, open) = run(3 * DAY, |_, _, _| {});
    assert!(open);
    assert_eq!(asked(&rows), [0, DAY, 2 * DAY]);
    assert_eq!(rows.len(), 3);
}

/// ADR-026 row "Open request": a verification recorded in the vault
/// closes the request at the next tick. The reaction to the change is
/// asked, acknowledged and logged as before.
#[test]
fn adr026_a_recorded_verification_closes_the_request() {
    let (rows, open) = run(HOUR, |second, vault, now| {
        if second == 1_800 {
            vault.verify(RECORDER, now);
        }
    });
    assert!(!open);
    assert_eq!(
        rows,
        [
            (0, Row::AskedVerified),
            (1_800, Row::AskedOther),
            (1_800, Row::Acked),
            (1_800, Row::AskedVerified),
        ]
    );
}

/// ADR-026 row "Open request", ADR-004 row "Host command": the operator
/// records the verification while the vault is stopped, as
/// `fstp-vault verify-first-admin` does. The first tick after the vault is
/// back closes the request.
#[test]
fn adr026_the_operators_offline_verification_closes_the_request() {
    let (rows, open) = run(HOUR, |second, vault, now| match second {
        600 => vault.stopped = true,
        900 => vault.verify(OPERATOR_VERIFIER, now),
        1_200 => vault.stopped = false,
        _ => {}
    });
    assert!(!open);
    assert_eq!(asked(&rows), [0, 1_200]);
}

/// ADR-026 row "Open request": a vault restored from an older copy has a
/// lower epoch. The cell asks again, and a verification recorded there
/// closes the request although its epoch is one the cell reacted to before.
#[test]
fn adr026_a_restored_vault_is_asked_again_and_closes_the_request() {
    let mut copy = None;
    let (rows, open) = run(HOUR, move |second, service, now| match second {
        100 => service.unrelated(1, now),
        200 => copy = Some(service.vault.clone()),
        300 => service.unrelated(2, now),
        400 => service.unrelated(3, now),
        500 => service.vault = copy.take().unwrap(),
        600 => service.verify(RECORDER, now),
        _ => {}
    });
    assert!(!open);
    assert_eq!(asked(&rows), [0, 100, 300, 400, 500, 600]);
}

/// I-24, ADR-026 row "Open request": on a busy vault an open request costs
/// one row for each change of the vault, besides the two rows of the
/// cell's reaction to it. With a change an hour no fallback comes due.
#[test]
fn i24_an_open_request_costs_one_row_for_each_vault_change() {
    let (rows, open) = run(DAY, |second, service, now| {
        if second % HOUR == 0 {
            service.unrelated(u128::try_from(second).unwrap(), now);
        }
    });
    assert!(open);
    let count = |row| rows.iter().filter(|(_, r)| *r == row).count();
    // The first ask, then one for each of the 23 changes.
    assert_eq!(count(Row::AskedVerified), 24);
    assert_eq!(count(Row::AskedOther), 23);
    assert_eq!(count(Row::Acked), 23);
}
