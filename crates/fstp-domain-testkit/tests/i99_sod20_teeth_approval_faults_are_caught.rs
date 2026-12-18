//! I-99 and SoD-20 teeth on M-PAY (design 6.1 "Teeth" and 6.2, R-PR-14).
//!
//! Each fault folds the record a broken engine would emit through the
//! public structural `apply`. The first approves a request whose
//! deliverables are accepted before the coordinator accepted its
//! milestones, and `always("I-99")` must report it. The second lets the
//! coordinator who accepted the milestones approve the payment, and the
//! third lets that coordinator release it. `always("SoD-20")` must report
//! both. Each runs on production and on the references alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain_testkit::r#gen::roster::Backend;
use fstp_domain_testkit::harness::mc::tripwire;
use fstp_domain_testkit::harness::teeth::{Injecting, expect_violation};
use fstp_domain_testkit::mc::pay_model::{
    M_PAY_STATES, PayMc, PayState, fault_approved_without_milestones, fault_coordinator_approves,
    fault_coordinator_releases, i99, sod20,
};
use fstp_mc::{Property, check};

fn caught(backend: Backend, fault: fn(&PayState) -> Option<PayState>, name: &'static str) {
    let model = PayMc::new(backend).unwrap_or_else(|e| panic!("M-PAY from genesis: {e}"));
    let mutant = Injecting::new(&model, fault);
    let property: fn(&PayState) -> Result<(), String> = if name == "I-99" { i99 } else { sod20 };
    let properties = vec![Property::<Injecting<'_, PayMc, _>>::always_with(
        name, property,
    )];
    let outcome = check(
        &mutant,
        &properties,
        &tripwire(M_PAY_STATES.saturating_mul(4)).with_stop_when_decided(true),
    );
    if let Err(e) = expect_violation(&outcome, name) {
        panic!("{e}");
    }
}

/// I-99, R-PR-14: an approval before the milestone acceptance is caught.
#[test]
fn i99_teeth_approval_without_milestone_acceptance_is_caught() {
    caught(
        Backend::Production,
        fault_approved_without_milestones,
        "I-99",
    );
}

/// I-99: the same fault is caught on the references alone.
#[test]
fn i99_teeth_approval_without_milestone_acceptance_is_caught_on_the_reference() {
    caught(
        Backend::Reference,
        fault_approved_without_milestones,
        "I-99",
    );
}

/// SoD-20: an approval by the coordinator who accepted the milestones is caught.
#[test]
fn sod20_teeth_coordinator_approving_is_caught() {
    caught(Backend::Production, fault_coordinator_approves, "SoD-20");
}

/// SoD-20: the same fault is caught on the references alone.
#[test]
fn sod20_teeth_coordinator_approving_is_caught_on_the_reference() {
    caught(Backend::Reference, fault_coordinator_approves, "SoD-20");
}

/// SoD-20: a release by the coordinator who accepted the milestones, and
/// who approved no line and not the payment, is caught.
#[test]
fn sod20_teeth_coordinator_releasing_is_caught() {
    caught(Backend::Production, fault_coordinator_releases, "SoD-20");
}

/// SoD-20: the same fault is caught on the references alone.
#[test]
fn sod20_teeth_coordinator_releasing_is_caught_on_the_reference() {
    caught(Backend::Reference, fault_coordinator_releases, "SoD-20");
}
