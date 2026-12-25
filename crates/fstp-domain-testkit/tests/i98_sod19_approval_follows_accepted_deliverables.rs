//! I-98 and SoD-19, machine over random payment chains (R-PR-13).
//!
//! The payment machine of `i05_sod04_releaser_is_never_acceptor_or_approver`
//! also draws committee outcomes on deliverables: accepted, changes
//! requested or rejected, by assigned reviewers, a mentor of the lead and
//! a finance approver who is no reviewer. Its chains accept the
//! deliverables by R1, R2 or R3, and R2 is also a finance approver. Every
//! command is compared with the payment reference in both directions.
//! After every step no request was approved before the deliverables of its
//! approved lines were accepted (I-98), and no deliverable acceptor
//! approved or released the request (SoD-19).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain_testkit::r#gen::roster::Backend;
use fstp_domain_testkit::mc::pay_model::PayMachine;
use fstp_prop::{Config, check_machine_with, run_machine};

/// I-98, SoD-19, R-PR-13: approval follows accepted deliverables, and no
/// deliverable acceptor approves or releases.
#[test]
fn i98_sod19_approval_follows_accepted_deliverables() {
    let machine = PayMachine::new(Backend::Production);
    check_machine_with(
        "i98_sod19_approval_follows_accepted_deliverables",
        Config::default().with_cases(64),
        &machine,
    );
}

/// I-98, SoD-19: the same machine with the reference as its own engine passes.
#[test]
fn i98_sod19_machine_agrees_with_its_reference() {
    let machine = PayMachine::new(Backend::Reference);
    let outcome = run_machine(
        "i98_sod19_machine_agrees_with_its_reference",
        Config::default().with_cases(64),
        &machine,
    );
    if let Some(f) = outcome.failure() {
        panic!("the reference-backed machine failed: {}", f.message);
    }
}
