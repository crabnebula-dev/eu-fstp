//! I-98 and SoD-19 teeth on M-PAY (design 6.1 "Teeth" and 6.2, R-PR-13).
//!
//! Each fault folds the record a broken engine would emit through the
//! public structural `apply`. The first approves an accepted request
//! before the committee accepted the deliverables of its approved lines,
//! and `always("I-98")` must report it. The second lets a reviewer who
//! accepted deliverables of the request approve it, and the third lets one
//! release it. `always("SoD-19")` must report both. Each runs on production and on the references alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain_testkit::r#gen::roster::Backend;
use fstp_domain_testkit::harness::mc::tripwire;
use fstp_domain_testkit::harness::teeth::{Injecting, expect_violation};
use fstp_domain_testkit::mc::pay_model::{
    M_PAY_STATES, PayMc, PayState, fault_approved_without_deliverables, fault_deliverer_approves,
    fault_deliverer_releases, i98, sod19,
};
use fstp_mc::{Property, check};

fn caught(backend: Backend, fault: fn(&PayState) -> Option<PayState>, name: &'static str) {
    let model = PayMc::new(backend).unwrap_or_else(|e| panic!("M-PAY from genesis: {e}"));
    let mutant = Injecting::new(&model, fault);
    let property: fn(&PayState) -> Result<(), String> = if name == "I-98" { i98 } else { sod19 };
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

/// I-98, R-PR-13: an approval before the deliverables are accepted is caught.
#[test]
fn i98_teeth_approval_without_accepted_deliverables_is_caught() {
    caught(
        Backend::Production,
        fault_approved_without_deliverables,
        "I-98",
    );
}

/// I-98: the same fault is caught on the references alone.
#[test]
fn i98_teeth_approval_without_accepted_deliverables_is_caught_on_the_reference() {
    caught(
        Backend::Reference,
        fault_approved_without_deliverables,
        "I-98",
    );
}

/// SoD-19: an approval by a reviewer who accepted the deliverables is caught.
#[test]
fn sod19_teeth_deliverable_acceptor_approving_is_caught() {
    caught(Backend::Production, fault_deliverer_approves, "SoD-19");
}

/// SoD-19: the same fault is caught on the references alone.
#[test]
fn sod19_teeth_deliverable_acceptor_approving_is_caught_on_the_reference() {
    caught(Backend::Reference, fault_deliverer_approves, "SoD-19");
}

/// SoD-19: a release by a reviewer who accepted the deliverables, and who
/// approved no line and not the payment, is caught.
#[test]
fn sod19_teeth_deliverable_acceptor_releasing_is_caught() {
    caught(Backend::Production, fault_deliverer_releases, "SoD-19");
}

/// SoD-19: the same fault is caught on the references alone.
#[test]
fn sod19_teeth_deliverable_acceptor_releasing_is_caught_on_the_reference() {
    caught(Backend::Reference, fault_deliverer_releases, "SoD-19");
}
