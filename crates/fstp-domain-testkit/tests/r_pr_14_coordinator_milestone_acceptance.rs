//! R-PR-14, I-99, SoD-20: the FSTP coordinator accepts the milestones of a
//! request after the committee accepts its deliverables, and before
//! finance approves the payment (`payment-requests.md` Milestone
//! acceptance, decided at the FSTP discussion of 2026-12-16).
//!
//! Lead c is granted 4.00 over two milestones of 2.00 and starts execution
//! from genesis by production commands. R1, R2 and R3 are its assigned
//! reviewers. COORDINATOR is the FSTP coordinator. FIN is a finance
//! approver and a coordinator, REL a payment releaser and a coordinator,
//! and R1 a coordinator too. FINREL approves, and R2 releases. Every step
//! runs on production and on the references, which must agree in both
//! directions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::command::DeclarationSubject;
use fstp_domain::id::{CommandId, LineId, PolicyVersionId, RequestId};
use fstp_domain::payment::{
    DeliverableStatus, deliverables_of, deliverables_ready, deliverables_waiting,
    milestones_waiting,
};
use fstp_domain::roles::Role;
use fstp_domain::{Answers, RuleRef};
use fstp_domain_testkit::r#gen::money::{
    FIN, FINREL, LC, MoneyDraft, MoneySetup, MoneyStory, PC, REL, Verdict, accept_line,
    accept_milestones, approve_payment, decide_deliverables, edit_p80, milestone_n,
    release_payment, request_payment, terminate,
};
use fstp_domain_testkit::r#gen::review::{COORDINATOR, R1, R2, R3, declare, tag};
use fstp_domain_testkit::r#gen::roster::{Backend, STAFF_PM, Step, T0};
use fstp_domain_testkit::reference::payment::RequestState;
use fstp_domain_testkit::vault::Relation;

const REQ: RequestId = RequestId::from_raw(38_001);
const LINE: LineId = LineId::from_raw(138_001);

fn setup() -> MoneySetup {
    let mut s = MoneySetup::sybil([400, 400, 400]);
    s.drafts = vec![MoneyDraft {
        lead: LC,
        proposal: PC,
        minor: false,
        milestones: vec![(milestone_n(PC, 0), 200, T0), (milestone_n(PC, 1), 200, T0)],
        negotiate: true,
    }];
    s.reviewers = vec![R1, R2, R3];
    s.staff = vec![
        (FINREL, Role::FinanceApprover),
        (FIN, Role::FinanceApprover),
        (FIN, Role::FstpCoordinator),
        (REL, Role::PaymentReleaser),
        (REL, Role::FstpCoordinator),
        (R1, Role::FstpCoordinator),
        (R2, Role::PaymentReleaser),
    ];
    s
}

fn state(s: &MoneyStory) -> Option<RequestState> {
    s.world.money.pay.requests.get(&REQ).map(|r| r.state)
}

/// Lead c in execution with one request of 2.00 on the first milestone,
/// its line accepted in full by R3. The request is ACCEPTED.
fn accepted(b: Backend) -> MoneyStory {
    let mut s = MoneyStory::new(&setup(), b).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    s.run(&request_payment(LC, REQ, PC, &[(LINE, milestone_n(PC, 0), 200)]).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    s.run(&accept_line(R3, REQ, LINE, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(state(&s), Some(RequestState::Accepted));
    s
}

fn deliver(by: fstp_domain::id::AccountId) -> Step {
    decide_deliverables(by, REQ, milestone_n(PC, 0), Verdict::Accept)
}

/// I-99, R-PR-14: finance approval waits for the coordinator, who accepts
/// only after the deliverables, once, and only as a coordinator.
fn approval_waits(b: Backend) {
    let mut s = accepted(b);
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: the deliverables are not accepted yet: {e}"));
    s.run(&deliver(R1))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts the deliverables: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the coordinator has not accepted: {e}"));
    for who in [LC, FINREL, R3] {
        s.refused(&accept_milestones(who, REQ))
            .unwrap_or_else(|e| panic!("R-PR-14: {who:?} is no coordinator: {e}"));
    }
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts: {e}"));
    s.refused(&accept_milestones(FIN, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: one acceptance per request: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the milestones are accepted: {e}"));
    s.run(&release_payment(R2, REQ))
        .unwrap_or_else(|e| panic!("I-05, SoD-20: R2 approved nothing: {e}"));
    assert_eq!(state(&s), Some(RequestState::Released));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// SoD-20: the coordinator who accepted the milestones neither approves
/// the payment nor releases it.
fn coordinator_neither_approves_nor_releases(b: Backend) {
    let mut s = accepted(b);
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the deliverables: {e}"));
    s.run(&accept_milestones(FIN, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: FIN accepts as coordinator: {e}"));
    s.refused(&approve_payment(FIN, REQ))
        .unwrap_or_else(|e| panic!("SoD-20: FIN accepted the milestones: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("SoD-20: FINREL accepted nothing: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));

    let mut s = accepted(b);
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the deliverables: {e}"));
    s.run(&accept_milestones(REL, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: REL accepts as coordinator: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the milestones are accepted: {e}"));
    s.refused(&release_payment(REL, REQ))
        .unwrap_or_else(|e| panic!("SoD-20: REL accepted the milestones: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// SoD-20: a coordinator who accepted the request's deliverables as an
/// assigned reviewer does not accept its milestones.
fn reviewer_does_not_accept_milestones(b: Backend) {
    let mut s = accepted(b);
    s.run(&deliver(R1))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts the deliverables: {e}"));
    s.refused(&accept_milestones(R1, REQ))
        .unwrap_or_else(|e| panic!("SoD-20: R1 accepted the deliverables: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// R-PR-14: once the coordinator accepted the milestones, the committee
/// records no further outcome, even on a milestone whose line ended at zero.
fn committee_closes_after_acceptance(b: Backend) {
    let mut s = MoneyStory::new(&setup(), b).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    let (l1, l2) = (LineId::from_raw(138_011), LineId::from_raw(138_012));
    let (m0, m1) = (milestone_n(PC, 0), milestone_n(PC, 1));
    s.run(&request_payment(LC, REQ, PC, &[(l1, m0, 200), (l2, m1, 200)]).unwrap())
        .unwrap_or_else(|e| panic!("c claims both milestones: {e}"));
    s.run(&accept_line(R3, REQ, l1, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("R3 approves the first line: {e}"));
    s.run(&accept_line(R3, REQ, l2, 0, true).unwrap())
        .unwrap_or_else(|e| panic!("I-60: R3 approves the second line at zero: {e}"));
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the paid milestone: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts: {e}"));
    s.refused(&decide_deliverables(R2, REQ, m1, Verdict::Changes))
        .unwrap_or_else(|e| panic!("R-PR-14: the committee is done: {e}"));
    assert_eq!(state(&s), Some(RequestState::Accepted));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// R-PR-14, I-64: an accepted request of a terminated grant waits for no
/// coordinator, so no queue offers an acceptance the domain refuses.
fn closed_grant_asks_for_no_acceptance(b: Backend) {
    let mut s = accepted(b);
    let waiting = |s: &MoneyStory| milestones_waiting(&s.world.life.rev.sod.state, REQ);
    assert!(!waiting(&s), "I-98: the deliverables are not accepted yet");
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the deliverables: {e}"));
    assert!(
        waiting(&s),
        "R-PR-14: the request waits for the coordinator"
    );
    s.run(&terminate(STAFF_PM, PC))
        .unwrap_or_else(|e| panic!("the programme manager terminates the grant: {e}"));
    assert!(!waiting(&s), "I-64: a closed grant waits for nobody");
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-64: the grant is closed: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// The programme manager sets P-80 to `value` as policy version `id`.
fn set_p80(s: &mut MoneyStory, id: u128, value: &str) {
    let head = s.world.head.clone().unwrap();
    s.run(&edit_p80(&head, PolicyVersionId::from_raw(id), value).unwrap())
        .unwrap_or_else(|e| panic!("P-80 set to {value}: {e}"));
}

/// I-98, P-80, R-PR-14: the quorum is judged when the coordinator accepts
/// the milestones. A P-80 raised later, or one that no longer reads, does
/// not strand the request.
fn later_p80_does_not_strand_the_request(b: Backend, later: &str) {
    let mut s = accepted(b);
    s.run(&deliver(R1))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts the deliverables: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts under P-80 = 1: {e}"));
    set_p80(&mut s, 938, later);
    if b == Backend::Production {
        let core = &s.world.life.rev.sod.state;
        assert!(deliverables_ready(core, REQ), "I-98: judged already");
        assert!(!deliverables_waiting(core, REQ), "the committee is done");
        assert_eq!(
            deliverables_of(core, REQ),
            Some(vec![(
                milestone_n(PC, 0),
                DeliverableStatus::Accepted {
                    acceptances: 1,
                    needed: 1
                }
            )]),
            "R-PR-13: the outcome the coordinator judged stays shown"
        );
    }
    s.refused(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-14: the committee is done: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98, I-99: finance approves under P-80 = {later}: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98, P-80: a P-80 raised before the coordinator accepts still counts.
/// The request goes back to the committee for the missing acceptance.
fn earlier_p80_asks_for_the_missing_acceptance(b: Backend) {
    let mut s = accepted(b);
    s.run(&deliver(R1))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts the deliverables: {e}"));
    set_p80(&mut s, 938, "2");
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: one acceptance of two: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98, I-99: nothing is judged yet: {e}"));
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 gives the second acceptance: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the milestones are accepted: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98, I-99: a request with a rejected milestone reaches neither the
/// coordinator nor finance, whatever P-80 says.
fn rejected_milestone_stays_refused(b: Backend) {
    let mut s = accepted(b);
    s.run(&decide_deliverables(
        R1,
        REQ,
        milestone_n(PC, 0),
        Verdict::Reject,
    ))
    .unwrap_or_else(|e| panic!("R-PR-13: R1 rejects the deliverables: {e}"));
    set_p80(&mut s, 938, "2");
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: the deliverables are rejected: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98, I-99: the deliverables are rejected: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// SoD-20: a coordinator who decided only a line of the request, here R1
/// as its assigned reviewer, does not accept its milestones.
fn line_decider_does_not_accept_milestones(b: Backend) {
    let mut s = MoneyStory::new(&setup(), b).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    s.run(&request_payment(LC, REQ, PC, &[(LINE, milestone_n(PC, 0), 200)]).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    s.run(&accept_line(R1, REQ, LINE, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("R-PR-08: R1 decides the line: {e}"));
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the deliverables: {e}"));
    let step = accept_milestones(R1, REQ);
    if b == Backend::Production {
        let ctx = step.ctx(s.world.now(), CommandId::from_bytes([0x38; 16]));
        let refusal = fstp_domain::decide(
            &s.world.life.rev.sod.state,
            &step.cmd,
            &ctx,
            &Answers::new(),
        )
        .expect_err("SoD-20: R1 decided a line");
        assert_eq!(refusal.rule, RuleRef::Sod20, "{refusal}");
    }
    s.refused(&step)
        .unwrap_or_else(|e| panic!("SoD-20: R1 decided a line: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// How a coordinator comes to have a conflict on the proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conflict {
    /// They declare it.
    Declared,
    /// The vault finds it.
    Detected,
}

/// I-03, R-PR-14: a coordinator with a conflict on the proposal does not
/// accept its milestones, whatever the state of the request. Another
/// coordinator of the programme does.
fn conflicted_coordinator_does_not_accept(b: Backend, how: Conflict) {
    let mut s = accepted(b);
    match how {
        Conflict::Declared => {
            s.run(&declare(
                COORDINATOR,
                DeclarationSubject::Proposal(PC),
                true,
                false,
            ))
            .unwrap_or_else(|e| panic!("R-CF-02: declared in execution: {e}"));
        }
        Conflict::Detected => {
            s.world
                .vault(|t| t.relate(tag(COORDINATOR), tag(LC), Relation::CoWorker))
                .unwrap_or_else(|e| panic!("R-CF-02: detected: {e}"));
        }
    }
    assert!(
        s.world.life.life.facts.contains(&(COORDINATOR, PC)),
        "{how:?}: the conflict is a fact"
    );
    let step = accept_milestones(COORDINATOR, REQ);
    let refused = |s: &mut MoneyStory, when: &str| {
        if b == Backend::Production {
            let ctx = step.ctx(s.world.now(), CommandId::from_bytes([0x39; 16]));
            let refusal = fstp_domain::decide(
                &s.world.life.rev.sod.state,
                &step.cmd,
                &ctx,
                &Answers::new(),
            )
            .expect_err("I-03: a conflict");
            assert_eq!(refusal.rule, RuleRef::I03, "{how:?}, {when}: {refusal}");
        }
        s.refused(&step)
            .unwrap_or_else(|e| panic!("I-03: {how:?}, {when}: {e}"));
    };
    refused(&mut s, "before the committee is done");
    s.run(&deliver(R2))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts the deliverables: {e}"));
    refused(&mut s, "when the request waits for a coordinator");
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: nobody accepted the milestones: {e}"));
    s.run(&accept_milestones(FIN, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: FIN has no conflict: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the milestones are accepted: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-03, R-PR-14: a declared conflict bars the milestone acceptance.
#[test]
fn i03_r_pr_14_declared_conflict_bars_the_milestone_acceptance() {
    conflicted_coordinator_does_not_accept(Backend::Production, Conflict::Declared);
    conflicted_coordinator_does_not_accept(Backend::Reference, Conflict::Declared);
}

/// I-03, R-PR-14: a detected conflict bars the milestone acceptance.
#[test]
fn i03_r_pr_14_detected_conflict_bars_the_milestone_acceptance() {
    conflicted_coordinator_does_not_accept(Backend::Production, Conflict::Detected);
    conflicted_coordinator_does_not_accept(Backend::Reference, Conflict::Detected);
}

/// I-98, P-80, R-PR-14: a P-80 raised, or made unreadable, after the
/// coordinator's acceptance does not strand the request.
#[test]
fn i98_p80_raised_after_milestone_acceptance_does_not_strand_the_request() {
    for later in ["2", "\"two\""] {
        later_p80_does_not_strand_the_request(Backend::Production, later);
        later_p80_does_not_strand_the_request(Backend::Reference, later);
    }
}

/// I-98, P-80: a P-80 raised before the acceptance asks for more acceptances.
#[test]
fn i98_p80_raised_before_milestone_acceptance_still_counts() {
    earlier_p80_asks_for_the_missing_acceptance(Backend::Production);
    earlier_p80_asks_for_the_missing_acceptance(Backend::Reference);
}

/// I-98, I-99: a rejected milestone stays refused to the coordinator and finance.
#[test]
fn i98_i99_rejected_milestone_reaches_neither_coordinator_nor_finance() {
    rejected_milestone_stays_refused(Backend::Production);
    rejected_milestone_stays_refused(Backend::Reference);
}

/// SoD-20: a coordinator who decided a line does not accept the milestones.
#[test]
fn sod20_line_decider_does_not_accept_the_milestones() {
    line_decider_does_not_accept_milestones(Backend::Production);
    line_decider_does_not_accept_milestones(Backend::Reference);
}

/// I-99, R-PR-14: finance approval waits for the coordinator's acceptance.
#[test]
fn i99_r_pr_14_approval_waits_for_the_coordinator() {
    approval_waits(Backend::Production);
    approval_waits(Backend::Reference);
}

/// SoD-20: the accepting coordinator neither approves nor releases.
#[test]
fn sod20_accepting_coordinator_neither_approves_nor_releases() {
    coordinator_neither_approves_nor_releases(Backend::Production);
    coordinator_neither_approves_nor_releases(Backend::Reference);
}

/// SoD-20: a reviewer who accepted the deliverables does not accept the milestones.
#[test]
fn sod20_deliverable_acceptor_does_not_accept_the_milestones() {
    reviewer_does_not_accept_milestones(Backend::Production);
    reviewer_does_not_accept_milestones(Backend::Reference);
}

/// R-PR-14: the committee records no outcome after the milestone acceptance.
#[test]
fn r_pr_14_committee_records_no_outcome_after_milestone_acceptance() {
    committee_closes_after_acceptance(Backend::Production);
    committee_closes_after_acceptance(Backend::Reference);
}

/// R-PR-14, I-64: a request of a closed grant waits for no coordinator.
/// Production only: the reader is production's.
#[test]
fn r_pr_14_i64_closed_grant_asks_for_no_milestone_acceptance() {
    closed_grant_asks_for_no_acceptance(Backend::Production);
}
