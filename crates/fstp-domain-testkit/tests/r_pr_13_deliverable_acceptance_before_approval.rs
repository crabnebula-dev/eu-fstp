//! R-PR-13, I-98, SoD-19: the committee accepts the deliverables of each
//! claimed milestone before finance approves the payment
//! (`payment-requests.md` Deliverable acceptance, decided 2026-12-16).
//!
//! Lead c is granted 4.00 over two milestones of 2.00 and starts execution
//! from genesis by production commands. R1, R2 and R3 are its assigned
//! reviewers. R2 is also a finance approver and R1 also a payment
//! releaser. FINREL approves and REL releases. Every step runs on
//! production and on the references, which must agree in both directions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::command::Actor;
use fstp_domain::id::{LineId, PolicyVersionId, RequestId};
use fstp_domain::payment::deliverables_waiting;
use fstp_domain::roles::Role;
use fstp_domain_testkit::r#gen::money::{
    FINREL, LC, MoneyDraft, MoneySetup, MoneyStory, PC, REL, Verdict, accept_line,
    accept_milestones, approve_payment, decide_deliverables, edit_p80, milestone_n,
    release_payment, request_payment,
};
use fstp_domain_testkit::r#gen::review::{COORDINATOR, R1, R2, R3};
use fstp_domain_testkit::r#gen::roster::{Backend, STAFF_PM, T0};
use fstp_domain_testkit::reference::money::Ext;
use fstp_domain_testkit::reference::payment::RequestState;

const REQ: RequestId = RequestId::from_raw(37_001);
const LINE: LineId = LineId::from_raw(137_001);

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
        (REL, Role::PaymentReleaser),
        (R2, Role::FinanceApprover),
        (R1, Role::PaymentReleaser),
    ];
    s
}

/// Lead c in execution with one request of 2.00 on the first milestone,
/// its line accepted in full by R3. The request is ACCEPTED.
fn accepted(b: Backend, p80: Option<&str>) -> MoneyStory {
    let mut s = MoneyStory::new(&setup(), b).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    if let Some(v) = p80 {
        let head = s.world.head.clone().unwrap();
        s.run(&edit_p80(&head, PolicyVersionId::from_raw(937), v).unwrap())
            .unwrap_or_else(|e| panic!("P-80 set to {v}: {e}"));
    }
    s.run(&request_payment(LC, REQ, PC, &[(LINE, milestone_n(PC, 0), 200)]).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    s.run(&accept_line(R3, REQ, LINE, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(state(&s), Some(RequestState::Accepted));
    s
}

fn state(s: &MoneyStory) -> Option<RequestState> {
    s.world.money.pay.requests.get(&REQ).map(|r| r.state)
}

fn deliver(
    by: fstp_domain::id::AccountId,
    verdict: Verdict,
) -> fstp_domain_testkit::r#gen::roster::Step {
    decide_deliverables(by, REQ, milestone_n(PC, 0), verdict)
}

/// I-98: finance approval waits for accepted deliverables, and only an
/// assigned reviewer decides them, on a milestone the request claims.
fn approval_waits(b: Backend) {
    let mut s = accepted(b, None);
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: no accepted deliverables yet: {e}"));
    for who in [LC, FINREL, REL] {
        s.refused(&deliver(who, Verdict::Accept))
            .unwrap_or_else(|e| panic!("R-PR-13: {who:?} is no assigned reviewer: {e}"));
    }
    s.refused(&decide_deliverables(
        R1,
        REQ,
        milestone_n(PC, 1),
        Verdict::Accept,
    ))
    .unwrap_or_else(|e| panic!("R-PR-13: no line of the request claims the milestone: {e}"));
    s.run(&deliver(R1, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts the deliverables: {e}"));
    s.refused(&deliver(R1, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: one outcome per reviewer: {e}"));
    s.refused(&deliver(R3, Verdict::Reject))
        .unwrap_or_else(|e| panic!("R-PR-13: no outcome once P-80 = 1 acceptance holds: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts the milestones: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: the deliverables are accepted: {e}"));
    s.refused(&release_payment(R1, REQ))
        .unwrap_or_else(|e| panic!("SoD-19: R1 accepted the deliverables: {e}"));
    s.run(&release_payment(REL, REQ))
        .unwrap_or_else(|e| panic!("I-05, SoD-19: REL accepted nothing: {e}"));
    assert_eq!(state(&s), Some(RequestState::Released));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// SoD-19 and P-80: with P-80 at 2, one acceptance is not enough, and
/// neither deliverable acceptor approves.
fn two_acceptances(b: Backend) {
    let mut s = accepted(b, Some("2"));
    s.run(&deliver(R2, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: one acceptance of the two P-80 asks for: {e}"));
    s.run(&deliver(R1, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 accepts too: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts the milestones: {e}"));
    s.refused(&approve_payment(R2, REQ))
        .unwrap_or_else(|e| panic!("SoD-19: R2 accepted the deliverables: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: two acceptances: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// R-PR-13: changes requested on the deliverables returns an accepted
/// request to the grantee.
fn changes_return_the_request(b: Backend) {
    let mut s = accepted(b, None);
    s.run(&deliver(R1, Verdict::Changes))
        .unwrap_or_else(|e| panic!("R-PR-13: changes requested from ACCEPTED: {e}"));
    assert_eq!(state(&s), Some(RequestState::ChangesRequested));
    s.refused(&deliver(R2, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: no outcome outside review: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("the request is no longer ACCEPTED: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// R-PR-13: a rejection is final, blocks approval, and lets the programme
/// manager close the request.
fn rejection_blocks_and_closes(b: Backend) {
    let mut s = accepted(b, None);
    let close = Ext::ClosePaymentRequest { request: REQ };
    let closed = |s: &mut MoneyStory| {
        s.ext(Actor::Account(STAFF_PM), close)
            .unwrap_or_else(|e| panic!("{close:?}: {e}"))
            .is_some()
    };
    assert!(
        !closed(&mut s),
        "O-51: an ACCEPTED request without rejected deliverables does not close"
    );
    s.run(&deliver(R1, Verdict::Reject))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 rejects: {e}"));
    s.refused(&deliver(R2, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: a rejection is final: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: rejected deliverables: {e}"));
    assert!(closed(&mut s), "R-PR-13: a blocked request closes");
    assert_eq!(state(&s), Some(RequestState::Closed));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98, R-PR-13: a rejection blocks approval even when the rejected
/// milestone's line ends at zero. R1 rejects the second milestone while its
/// line is undecided, R3 then approves that line at zero and the first in
/// full, and R1 accepts the first milestone.
fn rejection_blocks_a_zero_line(b: Backend) {
    let mut s = MoneyStory::new(&setup(), b).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    let (l1, l2) = (LineId::from_raw(137_011), LineId::from_raw(137_012));
    let (m0, m1) = (milestone_n(PC, 0), milestone_n(PC, 1));
    s.run(&request_payment(LC, REQ, PC, &[(l1, m0, 200), (l2, m1, 200)]).unwrap())
        .unwrap_or_else(|e| panic!("c claims both milestones: {e}"));
    s.run(&decide_deliverables(R1, REQ, m1, Verdict::Reject))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 rejects the second milestone: {e}"));
    s.run(&accept_line(R3, REQ, l2, 0, true).unwrap())
        .unwrap_or_else(|e| panic!("I-60: R3 approves the second line at zero: {e}"));
    s.run(&accept_line(R3, REQ, l1, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("R3 approves the first line: {e}"));
    s.run(&decide_deliverables(R1, REQ, m0, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R1 accepts the first milestone: {e}"));
    assert_eq!(state(&s), Some(RequestState::Accepted));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: a rejected milestone blocks approval: {e}"));
    let close = Ext::ClosePaymentRequest { request: REQ };
    assert!(
        s.ext(Actor::Account(STAFF_PM), close)
            .unwrap_or_else(|e| panic!("{close:?}: {e}"))
            .is_some(),
        "R-PR-13: the blocked request closes"
    );
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// R-PR-13, I-98: a milestone whose only line ends at zero needs no
/// acceptance. The request waits for the committee until the paid
/// milestone is accepted, then for finance alone, though the zero
/// milestone stays open. Production only: the reader is production's.
#[test]
fn r_pr_13_zero_milestone_keeps_no_request_waiting() {
    let mut s =
        MoneyStory::new(&setup(), Backend::Production).unwrap_or_else(|e| panic!("setup: {e}"));
    s.execute(PC)
        .unwrap_or_else(|e| panic!("c granted and in execution: {e}"));
    let (l1, l2) = (LineId::from_raw(137_021), LineId::from_raw(137_022));
    let (m0, m1) = (milestone_n(PC, 0), milestone_n(PC, 1));
    s.run(&request_payment(LC, REQ, PC, &[(l1, m0, 200), (l2, m1, 200)]).unwrap())
        .unwrap_or_else(|e| panic!("c claims both milestones: {e}"));
    s.run(&accept_line(R3, REQ, l1, 200, false).unwrap())
        .unwrap_or_else(|e| panic!("R3 approves the first line: {e}"));
    s.run(&accept_line(R3, REQ, l2, 0, true).unwrap())
        .unwrap_or_else(|e| panic!("I-60: R3 approves the second line at zero: {e}"));
    assert_eq!(state(&s), Some(RequestState::Accepted));
    let waiting = |s: &MoneyStory| deliverables_waiting(&s.world.life.rev.sod.state, REQ);
    assert!(
        waiting(&s),
        "R-PR-13: the paid milestone waits for acceptance"
    );
    s.run(&deliver(R1, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R1 accepts the paid milestone: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: the coordinator accepts the milestones: {e}"));
    assert!(
        !waiting(&s),
        "I-98: the zero milestone needs no acceptance, so nothing waits"
    );
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: finance approves: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// The programme manager sets P-80 to `value` as policy version `id`.
fn set_p80(s: &mut MoneyStory, id: u128, value: &str) {
    let head = s.world.head.clone().unwrap();
    s.run(&edit_p80(&head, PolicyVersionId::from_raw(id), value).unwrap())
        .unwrap_or_else(|e| panic!("P-80 set to {value}: {e}"));
}

/// I-98, R-PR-13: under a P-80 of 0 the programme has no committee review.
/// No outcome is recorded, and the request goes to the coordinator without
/// one. Finance still waits for that coordinator (I-99).
fn no_review_goes_to_the_coordinator(b: Backend) {
    let mut s = accepted(b, Some("0"));
    for verdict in [Verdict::Accept, Verdict::Changes, Verdict::Reject] {
        s.refused(&deliver(R1, verdict))
            .unwrap_or_else(|e| panic!("P-80 = 0: no outcome is recorded: {e}"));
    }
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-99: the coordinator has not accepted: {e}"));
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("R-PR-14: nothing else to wait for: {e}"));
    // I-98: a P-80 raised later does not reach the judged request.
    set_p80(&mut s, 938, "1");
    s.refused(&deliver(R1, Verdict::Reject))
        .unwrap_or_else(|e| panic!("R-PR-14: the committee is done: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: judged under P-80 = 0: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98: the review can be turned off while a request waits for it, and on
/// again before the coordinator accepts.
fn review_switches_until_the_coordinator_accepts(b: Backend) {
    let mut s = accepted(b, None);
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: P-80 = 1 lacks its acceptance: {e}"));
    set_p80(&mut s, 938, "0");
    set_p80(&mut s, 939, "1");
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: the review is on again: {e}"));
    set_p80(&mut s, 940, "0");
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: the review is off: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98: a rejection recorded before the review was turned off still
/// blocks the request.
fn rejection_outlives_the_review(b: Backend) {
    let mut s = accepted(b, None);
    s.run(&deliver(R1, Verdict::Reject))
        .unwrap_or_else(|e| panic!("R-PR-13: R1 rejects: {e}"));
    set_p80(&mut s, 938, "0");
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: rejected deliverables: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: rejected deliverables: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// SoD-19: an acceptance recorded before the review was turned off still
/// bars its reviewer from approving.
fn acceptor_stays_barred(b: Backend) {
    let mut s = accepted(b, Some("2"));
    s.run(&deliver(R2, Verdict::Accept))
        .unwrap_or_else(|e| panic!("R-PR-13: R2 accepts: {e}"));
    set_p80(&mut s, 938, "0");
    s.run(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("I-98: the review is off: {e}"));
    s.refused(&approve_payment(R2, REQ))
        .unwrap_or_else(|e| panic!("SoD-19: R2 accepted the deliverables: {e}"));
    s.run(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("I-98: FINREL accepted nothing: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// P-80 fails closed: a value that is not a whole number refuses the
/// approval, and the coordinator's acceptance before it.
fn unreadable_p80_fails_closed(b: Backend, value: &str) {
    let mut s = accepted(b, Some(value));
    s.refused(&accept_milestones(COORDINATOR, REQ))
        .unwrap_or_else(|e| panic!("P-80 = {value} does not read: {e}"));
    s.refused(&deliver(R1, Verdict::Accept))
        .unwrap_or_else(|e| panic!("P-80 does not read: {e}"));
    s.refused(&approve_payment(FINREL, REQ))
        .unwrap_or_else(|e| panic!("P-80 does not read: {e}"));
    s.invariants().unwrap_or_else(|e| panic!("{e}"));
}

/// I-98, R-PR-13: finance approval waits for accepted deliverables.
#[test]
fn i98_r_pr_13_approval_waits_for_accepted_deliverables() {
    approval_waits(Backend::Production);
    approval_waits(Backend::Reference);
}

/// SoD-19, P-80: two acceptances, and no deliverable acceptor approves.
#[test]
fn sod19_p80_two_acceptances_and_no_acceptor_approves() {
    two_acceptances(Backend::Production);
    two_acceptances(Backend::Reference);
}

/// R-PR-13: changes requested on the deliverables returns the request.
#[test]
fn r_pr_13_changes_requested_returns_the_request() {
    changes_return_the_request(Backend::Production);
    changes_return_the_request(Backend::Reference);
}

/// R-PR-13, I-98: a rejection blocks approval and the request closes.
#[test]
fn r_pr_13_rejection_blocks_approval_and_closes() {
    rejection_blocks_and_closes(Backend::Production);
    rejection_blocks_and_closes(Backend::Reference);
}

/// I-98, R-PR-13: a rejection blocks approval though its line ends at zero.
#[test]
fn i98_r_pr_13_rejection_blocks_approval_of_a_zero_line() {
    rejection_blocks_a_zero_line(Backend::Production);
    rejection_blocks_a_zero_line(Backend::Reference);
}

/// I-98, P-80: an unreadable P-80 refuses the approval.
#[test]
fn i98_p80_unreadable_value_fails_closed() {
    for value in ["\"two\"", "\"0\"", "null", "-1", "false"] {
        unreadable_p80_fails_closed(Backend::Production, value);
        unreadable_p80_fails_closed(Backend::Reference, value);
    }
}

/// I-98, R-PR-13, P-80: a programme without committee review.
#[test]
fn i98_r_pr_13_p80_zero_goes_to_the_coordinator_without_a_review() {
    no_review_goes_to_the_coordinator(Backend::Production);
    no_review_goes_to_the_coordinator(Backend::Reference);
}

/// I-98, P-80: the live value counts until the coordinator accepts.
#[test]
fn i98_p80_zero_is_live_until_the_coordinator_accepts() {
    review_switches_until_the_coordinator_accepts(Backend::Production);
    review_switches_until_the_coordinator_accepts(Backend::Reference);
}

/// I-98, P-80: turning the review off lifts no rejection.
#[test]
fn i98_p80_zero_keeps_a_recorded_rejection() {
    rejection_outlives_the_review(Backend::Production);
    rejection_outlives_the_review(Backend::Reference);
}

/// SoD-19, P-80: turning the review off frees no deliverable acceptor.
#[test]
fn sod19_p80_zero_keeps_an_acceptor_from_approving() {
    acceptor_stays_barred(Backend::Production);
    acceptor_stays_barred(Backend::Reference);
}
