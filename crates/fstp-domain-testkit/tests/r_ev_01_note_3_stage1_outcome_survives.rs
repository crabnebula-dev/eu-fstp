//! R-EV-01, NOTE 3: the recorded stage 1 outcome that the call board
//! counts from (issue #100).
//!
//! `fstp_domain::view::stage1_passed` reads the recorded stage 1 close.
//! A proposal that passed keeps counting as selected after it is
//! withdrawn or ranked below the cut-off. A proposal withdrawn before its
//! close has no outcome. A NOT_SELECTED at stage 1 reads as not passed,
//! and a NOT_SELECTED below the cut-off reads as passed, so the board
//! splits the two.
//!
//! Each story runs production commands from genesis with PR1 by L1 and
//! PR2 by L2 in call 1, on the weights (1, 1) instance at P-02 50.00.
//! Every account and text is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::decision::Vote;
use fstp_domain::id::ProposalId;
use fstp_domain::rules::StateTag;
use fstp_domain::view::{stage1_passed, submitted};
use fstp_domain_testkit::r#gen::review::{L1, L2, PR1, PR2, R1, R2, R3, withdraw};
use fstp_domain_testkit::r#gen::roster::{Backend, call};
use fstp_domain_testkit::mc::life_model::{
    Story, ballots, cut_off, cut_off_decision, life_judges, story_setup,
};

fn story() -> Story {
    let setup = story_setup(vec![(L1, PR1, false), (L2, PR2, false)], life_judges());
    Story::new(&setup, Backend::Production, |_| {}).unwrap_or_else(|e| panic!("{e}"))
}

fn outcome(s: &Story, p: ProposalId) -> Option<bool> {
    stage1_passed(&s.world.rev.sod.state, p)
}

/// R-EV-01, NOTE 3: a proposal withdrawn before its stage 1 close has no
/// recorded outcome, so it never counts as selected.
#[test]
fn r_ev_01_note_3_withdrawn_before_stage1_close_has_no_outcome() {
    let mut s = story();
    s.to_stage1(L1, PR1, &[R1, R2])
        .unwrap_or_else(|e| panic!("PR1 to STAGE1: {e}"));
    assert_eq!(outcome(&s, PR1), None, "no close is recorded in STAGE1");
    s.run(&withdraw(L1, PR1))
        .unwrap_or_else(|e| panic!("withdraw PR1: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::Withdrawn));
    assert_eq!(outcome(&s, PR1), None);
    assert!(
        submitted(&s.world.rev.sod.state, PR1),
        "NOTE 10: it was submitted, so the board keeps its row"
    );
}

/// R-EV-01, NOTE 3: a proposal withdrawn after it passed stage 1 keeps
/// its recorded pass, so it still counts as selected.
#[test]
fn r_ev_01_note_3_withdrawn_after_stage1_pass_keeps_its_pass() {
    let mut s = story();
    s.closed(L1, PR1, &[R1, R2], &[vec![2, 2], vec![2, 2]])
        .unwrap_or_else(|e| panic!("PR1 closed: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::Stage2));
    assert_eq!(outcome(&s, PR1), Some(true));
    s.run(&withdraw(L1, PR1))
        .unwrap_or_else(|e| panic!("withdraw PR1: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::Withdrawn));
    assert_eq!(outcome(&s, PR1), Some(true));
}

/// R-EV-01, NOTE 3, I-08: a score exactly at P-02 ends NOT_SELECTED at
/// stage 1, and the recorded outcome reads as not passed.
#[test]
fn r_ev_01_note_3_not_selected_at_stage1_reads_not_passed() {
    let mut s = story();
    s.closed(L1, PR1, &[R1, R2], &[vec![1, 1], vec![1, 1]])
        .unwrap_or_else(|e| panic!("PR1 closed: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::NotSelected));
    assert_eq!(outcome(&s, PR1), Some(false));
}

/// R-EV-01, NOTE 3, NOTE 6: a proposal ranked below the cut-off becomes
/// NOT_SELECTED and keeps its recorded stage 1 pass, so the board counts
/// it as selected and as not selected below the cut-off.
#[test]
fn r_ev_01_note_3_not_selected_below_cut_off_keeps_its_pass() {
    let mut s = story();
    s.submit(L2, PR2).unwrap_or_else(|e| panic!("{e}"));
    s.ranked(L1, PR1, &[R1, R2], &[vec![2, 2], vec![2, 2]])
        .unwrap_or_else(|e| panic!("PR1 to RANKED: {e}"));
    s.ranked(L2, PR2, &[R1, R2], &[vec![2, 1], vec![2, 1]])
        .unwrap_or_else(|e| panic!("PR2 to RANKED: {e}"));
    s.run(&cut_off(
        R1,
        cut_off_decision(1),
        call(1),
        vec![PR1, PR2],
        1,
        false,
        ballots(&[R1, R2, R3], Vote::For),
    ))
    .unwrap_or_else(|e| panic!("cut-off: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::IrcReview));
    assert_eq!(s.state(PR2), Some(StateTag::NotSelected));
    assert_eq!(outcome(&s, PR1), Some(true));
    assert_eq!(outcome(&s, PR2), Some(true));
}

/// R-EV-01, NOTE 3, NOTE 10: a draft withdrawn before submission has no
/// recorded submission and no stage 1 outcome, so the board gives it no
/// row.
#[test]
fn r_ev_01_note_3_withdrawn_draft_was_never_submitted() {
    let mut s = story();
    assert_eq!(s.state(PR1), Some(StateTag::Draft));
    s.run(&withdraw(L1, PR1))
        .unwrap_or_else(|e| panic!("withdraw the draft PR1: {e}"));
    assert_eq!(s.state(PR1), Some(StateTag::Withdrawn));
    assert!(!submitted(&s.world.rev.sod.state, PR1));
    assert_eq!(outcome(&s, PR1), None);
}
