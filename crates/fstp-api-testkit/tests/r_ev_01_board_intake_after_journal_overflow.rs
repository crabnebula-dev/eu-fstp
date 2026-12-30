//! Issue #116: `call.board` and `intake.queue` must read a submitted
//! proposal's plan from the domain state rather than the bounded journal.
//!
//! When a proposal overflows the journal's per-proposal plan bound
//! (`MAX_PLANS = 1_000`), the journal marks that proposal as lost. After a
//! restart (empty content cache), reading `call.board` or `intake.queue`
//! must still resolve the submitted title from the workspace port using the
//! domain state's recorded submission, while missing workspace content
//! still fails closed.
//!
//! Every account and text is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_api_core::decode::{Method, decode_route};
use fstp_api_core::model::ReadModel;
use fstp_api_core::port::{LoginMethod, SealOwner, Sealer, WorkspaceSlot, Workspaces, api_core};
use fstp_api_core::{ApiError, Credential, ErrorCode, OpResult, RequestHead};
use fstp_api_testkit::fake::fixture::{
    ADMIN, ADMIN_2, CALL_OPEN, LEAD, OWNER, PX, START, World, setup,
};
use fstp_api_testkit::fake::{FakePorts, port_seams};
use fstp_domain::id::{AccountId, CommandId, MilestoneId, PlanVersionId};
use fstp_domain::roles::Role;
use fstp_domain_testkit::r#gen::review::{attest_adult_leads, record_plan, review_truth, submit};
use fstp_domain_testkit::r#gen::roster::T0;
use fstp_engine::Engine;
use fstp_json::ToJson;
use fstp_ledger::MemStore;
use fstp_rt::future::block_on;

const COORDINATOR: AccountId = AccountId::from_raw(50);
const SUBMITTED_PLAN: PlanVersionId = PlanVersionId::from_raw(2_001);
const SUBMITTED_TITLE: &str = "Submitted title surviving journal overflow";

/// The I-85 world with `PX` submitted after recording more than `MAX_PLANS`
/// (1,000) plan versions, so the bounded journal marks `PX` as lost.
fn overflowed_world() -> World {
    let mut s = setup();
    s.judges.push((COORDINATOR, Role::FstpCoordinator, None));
    let mut truth = review_truth(s.accounts());
    attest_adult_leads(&mut truth, s.drafts.iter().map(|d| (d.lead, d.minor)));
    let vault = fstp_api_testkit::fake::FakeVault::new(truth.clone());
    let mut engine = Engine::open(MemStore::new(), vault.oracle()).unwrap();
    let mut all = s.steps().unwrap();
    for step in &mut all {
        if let fstp_domain::Command::CreateProgramme { policy } = &mut step.cmd {
            policy.frozen.p09.0.clear();
        }
    }
    let mut prev_plan = all.iter().rev().find_map(|step| match step.cmd {
        fstp_domain::Command::RecordPlanVersion { proposal, plan, .. } if proposal == PX => {
            Some(plan)
        }
        _ => None,
    });
    for raw in 1_001u128..=2_001u128 {
        let plan = PlanVersionId::from_raw(raw);
        let mut step = record_plan(LEAD, plan, PX, &[MilestoneId::from_raw(raw)]).unwrap();
        if let fstp_domain::Command::RecordPlanVersion { supersedes, .. } = &mut step.cmd {
            *supersedes = prev_plan;
        }
        all.push(step);
        prev_plan = Some(plan);
    }
    all.push(submit(LEAD, PX, SUBMITTED_PLAN, false));
    for (i, step) in all.into_iter().enumerate() {
        let mut b = *b"i116_board:\0\0\0\0\0";
        let k = u32::try_from(i).unwrap().to_be_bytes();
        b[12..16].copy_from_slice(&k);
        let ctx = step.ctx(T0, CommandId::from_bytes(b));
        fstp_domain_testkit::activation::run_core(&mut engine, &step.cmd, ctx)
            .unwrap_or_else(|e| panic!("world step {i} {:?}: {e}", step.cmd.kind()));
    }
    let (store, _, _) = engine.into_parts();
    World {
        store,
        truth,
        start: START,
        admins: [ADMIN, ADMIN_2].into_iter().collect(),
    }
}

fn seed_submitted_workspace(ports: &FakePorts) {
    let mut obj = fstp_json::Object::new();
    let _ = obj.insert("title", fstp_json::Value::from(SUBMITTED_TITLE));
    let _ = obj.insert("summary", fstp_json::Value::from(""));
    let _ = obj.insert("narrative", fstp_json::Value::from(""));
    let bytes = fstp_json::to_canonical(&fstp_json::Value::Object(obj))
        .unwrap()
        .into_bytes();
    let sealed = block_on(ports.sealer.seal(SealOwner::Workspace(PX), &bytes)).unwrap();
    block_on(
        ports
            .workspaces
            .put(PX, WorkspaceSlot::Submitted(SUBMITTED_PLAN), sealed),
    )
    .unwrap();
}

/// Issue #116: losing a submitted proposal from the bounded journal and
/// starting with an empty content cache must still serve `call.board` and
/// `intake.queue` with the proposal's submitted title.
#[test]
fn board_and_intake_queue_survive_journal_overflow_with_empty_cache() {
    let ports = FakePorts::new(&overflowed_world(), port_seams().unwrap()).unwrap();
    seed_submitted_workspace(&ports);

    // A fresh ApiCore has an empty in-memory content cache, as after a restart.
    let core = api_core(ports.clone());

    let owner_login = ports.sessions.login(OWNER, LoginMethod::Passkey);
    let board_path = format!("/calls/{}/board", CALL_OPEN.raw());
    let board_op = decode_route(Method::Get, &board_path, &[]).unwrap();
    let board = block_on(core.dispatch(
        Credential::SessionCookie(owner_login.cookie),
        &RequestHead::new(),
        board_op,
    ))
    .unwrap_or_else(|e| panic!("{board_path}: {}", e.to_json().to_compact()));
    match board {
        OpResult::Done {
            body: ReadModel::Board(rows),
            ..
        } => {
            assert_eq!(rows.len(), 1, "expected one board row");
            assert_eq!(rows[0].row.proposal, PX.raw());
            assert_eq!(rows[0].row.title, SUBMITTED_TITLE);
        }
        other => panic!("unexpected board reply: {}", other.to_json().to_compact()),
    }

    let coord_login = ports.sessions.login(COORDINATOR, LoginMethod::Passkey);
    let intake_path = format!("/calls/{}/intake", CALL_OPEN.raw());
    let intake_op = decode_route(Method::Get, &intake_path, &[]).unwrap();
    let intake = block_on(core.dispatch(
        Credential::SessionCookie(coord_login.cookie),
        &RequestHead::new(),
        intake_op,
    ))
    .unwrap_or_else(|e| panic!("{intake_path}: {}", e.to_json().to_compact()));
    match intake {
        OpResult::Done {
            body: ReadModel::IntakeQueue(queue),
            ..
        } => {
            assert_eq!(queue.proposals.len(), 1, "expected one intake row");
            assert_eq!(queue.proposals[0].proposal, PX.raw());
            assert_eq!(queue.proposals[0].title, SUBMITTED_TITLE);
        }
        other => panic!("unexpected intake reply: {}", other.to_json().to_compact()),
    }
}

/// Issue #116: when the workspace port does not hold the submitted content,
/// both `call.board` and `intake.queue` still fail closed.
#[test]
fn board_and_intake_queue_fail_closed_when_workspace_content_is_missing() {
    let ports = FakePorts::new(&overflowed_world(), port_seams().unwrap()).unwrap();
    let core = api_core(ports.clone());

    let owner_login = ports.sessions.login(OWNER, LoginMethod::Passkey);
    let board_path = format!("/calls/{}/board", CALL_OPEN.raw());
    let board_op = decode_route(Method::Get, &board_path, &[]).unwrap();
    let board_err = block_on(core.dispatch(
        Credential::SessionCookie(owner_login.cookie),
        &RequestHead::new(),
        board_op,
    ))
    .unwrap_err();
    assert!(
        matches!(
            board_err,
            ApiError::Refused {
                code: ErrorCode::Unavailable,
                ..
            }
        ),
        "expected Unavailable, got {board_err:?}"
    );

    let coord_login = ports.sessions.login(COORDINATOR, LoginMethod::Passkey);
    let intake_path = format!("/calls/{}/intake", CALL_OPEN.raw());
    let intake_op = decode_route(Method::Get, &intake_path, &[]).unwrap();
    let intake_err = block_on(core.dispatch(
        Credential::SessionCookie(coord_login.cookie),
        &RequestHead::new(),
        intake_op,
    ))
    .unwrap_err();
    assert!(
        matches!(
            intake_err,
            ApiError::Refused {
                code: ErrorCode::Unavailable,
                ..
            }
        ),
        "expected Unavailable, got {intake_err:?}"
    );
}
