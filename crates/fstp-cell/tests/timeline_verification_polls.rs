//! How often the timeline task asks the vault about an open verification
//! request (ADR-026 record of lane L24, row "Open request"). Every ask is
//! logged and anchored in the vault (I-24), so an open request must not
//! cost a row at every tick.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use fstp_cell::engine::{CellEngine, Unanchored, VaultClient};
use fstp_cell::tasks::{Clock, timeline};
use fstp_cell_core::CellRecord;
use fstp_cell_core::driver::VaultFault;
use fstp_cell_core::release::ReleaseRecord;
use fstp_domain::id::{AccountId, ContentDigest, VaultEpoch};
use fstp_domain::oracle::{Answer, Answers, Query};
use fstp_domain::time::Timestamp;
use fstp_ledger::{MemStore, RecordStore, Seq};
use fstp_rt::Shutdown;
use fstp_rt::tokio::TokioRuntime;

const CELL: [u8; 16] = [0xCE; 16];
const SECOND_US: i64 = 1_000_000;
const START: i64 = 1_800_000_000 * SECOND_US;
const PERSON: AccountId = AccountId::from_raw(77);

/// What the clock and the vault of one run share.
#[derive(Default)]
struct Shared {
    now: AtomicI64,
    verified: AtomicBool,
    /// The second, counted from the start, of each `IsVerified` ask.
    asked: Mutex<Vec<i64>>,
}

/// A vault that says whether the person is verified and notes each ask.
struct Vault(Arc<Shared>);

impl VaultClient for Vault {
    fn epoch(&self) -> impl Future<Output = Result<VaultEpoch, VaultFault>> + Send {
        std::future::ready(Ok(VaultEpoch::from_raw(0)))
    }

    fn ask(
        &self,
        queries: &[Query],
        _reaction_for: Option<VaultEpoch>,
        _at: Timestamp,
    ) -> impl Future<Output = Result<Answers, VaultFault>> + Send {
        let mut out = Answers::new();
        for q in queries {
            assert_eq!(*q, Query::IsVerified { account: PERSON });
            let second = (self.0.now.load(Ordering::SeqCst) - START) / SECOND_US;
            self.0.asked.lock().unwrap().push(second);
            out.insert(
                q.clone(),
                Answer {
                    holds: self.0.verified.load(Ordering::SeqCst),
                    accounts: None,
                    epoch: VaultEpoch::from_raw(0),
                    digest: ContentDigest::from_bytes([0; 32]),
                },
            );
        }
        std::future::ready(Ok(out))
    }

    fn ack(
        &self,
        _epoch: VaultEpoch,
        _seq: Seq,
        _link: [u8; 32],
    ) -> impl Future<Output = Result<(), VaultFault>> + Send {
        std::future::ready(Ok(()))
    }
}

/// A clock that jumps to the end of each sleep. The person is verified
/// from `verified_at` on, and the task stops at `end`.
struct Jump {
    shared: Arc<Shared>,
    verified_at: i64,
    end: i64,
    shutdown: Arc<Shutdown>,
}

impl Clock for Jump {
    fn now(&self) -> i64 {
        self.shared.now.load(Ordering::SeqCst)
    }

    async fn sleep_until(&self, at: i64) {
        if at > self.end {
            self.shutdown.trigger();
            std::future::pending::<()>().await;
        }
        self.shared
            .verified
            .store(at >= self.verified_at, Ordering::SeqCst);
        self.shared.now.store(at, Ordering::SeqCst);
    }
}

/// Runs the timeline task for `seconds` over a cell with one open request
/// of a person the vault verifies at `verified_at` seconds. Gives the
/// seconds of the asks and whether the request is still open.
fn run(seconds: i64, verified_at: i64) -> (Vec<i64>, bool) {
    let rt = TokioRuntime::new_multi_thread(2).unwrap();
    let rt2 = rt.clone();
    rt.block_on(async move {
        let mut mem = MemStore::new();
        let head = RecordStore::head(&mem);
        let request = CellRecord::Release(ReleaseRecord::VerificationRequested { account: PERSON });
        RecordStore::append(&mut mem, head, START, [1; 16], vec![request]).unwrap();
        let store = Unanchored::open(mem, CELL).await.unwrap();
        let shared = Arc::new(Shared::default());
        shared.now.store(START, Ordering::SeqCst);
        let shutdown = Arc::new(Shutdown::new());
        let (engine, _task) =
            CellEngine::start(&rt2, store, Vault(Arc::clone(&shared)), &shutdown, 8)
                .await
                .unwrap();
        let clock = Jump {
            shared: Arc::clone(&shared),
            verified_at: START + verified_at * SECOND_US,
            end: START + seconds * SECOND_US,
            shutdown: Arc::clone(&shutdown),
        };
        let stop = shutdown.signal();
        timeline::run(&clock, &engine, &timeline::NoSessions, &stop).await;
        let asked = shared.asked.lock().unwrap().clone();
        (asked, engine.state().verification_requested(PERSON))
    })
}

/// I-24, ADR-026 record of lane L24, row "Open request": the task asks
/// about an open request at once, then waits 1 s, 2 s and so on up to
/// 60 s between two asks.
#[test]
fn adr026_an_open_request_is_asked_about_with_a_growing_wait() {
    let (asked, open) = run(400, 1_000);
    assert!(open);
    assert_eq!(
        asked,
        [0, 1, 3, 7, 15, 31, 63, 123, 183, 243, 303, 363],
        "one ask costs one row in the vault's chain"
    );
}

/// ADR-026 record of lane L24, row "Open request": the next ask after the
/// vault confirmed the person closes the request, at most 60 s later, and
/// nothing asks again.
#[test]
fn adr026_a_confirmed_request_closes_at_the_next_ask() {
    let (asked, open) = run(400, 130);
    assert!(!open);
    assert_eq!(asked, [0, 1, 3, 7, 15, 31, 63, 123, 183]);
}
