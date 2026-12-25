//! R-EV-01, NOTE 3, NOTE 10: the call board through the API interface
//! (issue #100).
//!
//! The I-85 world holds PX, a draft of call 3 that was never submitted.
//! Its lead withdraws it through a production command. The board of
//! call 3, read through `ApiCore::dispatch` by the programme manager,
//! gives no row for it. Before the fix the board looked up a submitted
//! title for every WITHDRAWN proposal and refused the whole read.
//!
//! Every account and text is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_api_core::decode::{Method, decode_route};
use fstp_api_core::model::ReadModel;
use fstp_api_core::port::{LoginMethod, api_core};
use fstp_api_core::{Credential, OpResult, RequestHead};
use fstp_api_testkit::fake::fixture::{
    ADMIN, ADMIN_2, CALL_OPEN, LEAD, OWNER, PX, START, World, steps, truth,
};
use fstp_api_testkit::fake::{FakePorts, port_seams};
use fstp_domain::StateTag;
use fstp_domain::id::CommandId;
use fstp_domain_testkit::r#gen::review::withdraw;
use fstp_domain_testkit::r#gen::roster::T0;
use fstp_engine::Engine;
use fstp_json::ToJson;
use fstp_ledger::MemStore;
use fstp_rt::future::block_on;

/// The I-85 world with PX withdrawn while still a draft.
fn world() -> World {
    let truth = truth();
    let vault = fstp_api_testkit::fake::FakeVault::new(truth.clone());
    let mut engine = Engine::open(MemStore::new(), vault.oracle()).unwrap();
    let mut all = steps().unwrap();
    all.push(withdraw(LEAD, PX));
    for (i, step) in all.into_iter().enumerate() {
        let mut b = *b"r_ev_01_board:\0\0";
        let k = u16::try_from(i).unwrap().to_be_bytes();
        b[14] = k[0];
        b[15] = k[1];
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

/// R-EV-01, NOTE 3, NOTE 10: a draft withdrawn before submission is no
/// row of the board, and the board read still completes.
#[test]
fn r_ev_01_note_3_board_skips_a_draft_withdrawn_before_submission() {
    let ports = FakePorts::new(&world(), port_seams().unwrap()).unwrap();
    assert_eq!(
        fstp_domain::view::proposal_state(&ports.engine.state().core, PX),
        Some(StateTag::Withdrawn),
        "PX is withdrawn"
    );
    let core = api_core(ports.clone());
    let login = ports.sessions.login(OWNER, LoginMethod::Passkey);
    let path = format!("/calls/{}/board", CALL_OPEN.raw());
    let op = decode_route(Method::Get, &path, &[]).unwrap();
    let got = block_on(core.dispatch(
        Credential::SessionCookie(login.cookie),
        &RequestHead::new(),
        op,
    ))
    .unwrap_or_else(|e| panic!("{path}: {}", e.to_json().to_compact()));
    match got {
        OpResult::Done {
            body: ReadModel::Board(rows),
            ..
        } => assert_eq!(rows, Vec::new(), "no row for a never submitted proposal"),
        other => panic!("the board read: {}", other.to_json().to_compact()),
    }
}
