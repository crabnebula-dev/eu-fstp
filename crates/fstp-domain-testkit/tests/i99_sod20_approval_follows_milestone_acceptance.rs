//! I-99 and SoD-20, machine over random payment chains (R-PR-14).
//!
//! The payment machine of `i05_sod04_releaser_is_never_acceptor_or_approver`
//! also draws milestone acceptances by the coordinator, by FINREL, who is
//! a coordinator, finance approver and releaser, and by R2, who is no
//! coordinator. Its chains accept the milestones by the coordinator or by
//! FINREL. Every command is compared with the payment reference in both
//! directions. After every step no request was approved before the
//! coordinator accepted its milestones (I-99), and the accepting
//! coordinator decided no line or deliverable of the request and neither
//! approved nor released it (SoD-20).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain_testkit::r#gen::roster::Backend;
use fstp_domain_testkit::mc::pay_model::PayMachine;
use fstp_prop::{Config, check_machine_with, run_machine};

/// I-99, SoD-20, R-PR-14: approval follows the coordinator's milestone
/// acceptance, and the accepting coordinator neither approves nor releases.
#[test]
fn i99_sod20_approval_follows_milestone_acceptance() {
    let machine = PayMachine::new(Backend::Production);
    check_machine_with(
        "i99_sod20_approval_follows_milestone_acceptance",
        Config::default().with_cases(64),
        &machine,
    );
}

/// I-99, SoD-20: the same machine with the reference as its own engine passes.
#[test]
fn i99_sod20_machine_agrees_with_its_reference() {
    let machine = PayMachine::new(Backend::Reference);
    let outcome = run_machine(
        "i99_sod20_machine_agrees_with_its_reference",
        Config::default().with_cases(64),
        &machine,
    );
    if let Some(f) = outcome.failure() {
        panic!("the reference-backed machine failed: {}", f.message);
    }
}
