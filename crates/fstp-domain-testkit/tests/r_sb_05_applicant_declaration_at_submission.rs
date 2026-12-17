//! R-SB-05: the applicant declaration at submission (issue 103).
//!
//! A call published now freezes [`RulesVersion::CURRENT`], which includes
//! the applicant declaration. Every submission on such a call records the
//! declaration with its wording version. A call published before names no
//! rules version: its ledger replays unchanged, and no declaration is
//! invented for its submissions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::command::{Actor, Command};
use fstp_domain::id::{CallId, ProposalId};
use fstp_domain::proposal::{ApplicantDeclaration, DeclarationWording};
use fstp_domain::record::{Record, RulesVersion, Transitioned};
use fstp_domain::refusal::RuleRef;
use fstp_domain::rules::{Row, StateTag};
use fstp_domain::state::State;
use fstp_domain_testkit::r#gen::review::{
    DECLARATION, PR1, PR2, PR3, PR4, ReviewSetup, ReviewWorld, judged, machine_accounts,
    machine_setup, plan_of, records_of, review_truth, run_records, scenario_from, submit,
};
use fstp_domain_testkit::r#gen::roster::{Backend, Step, T0};
use fstp_domain_testkit::reference::review::RevView;
use fstp_json::{FromJson, ToJson, Value};
use fstp_ledger::Seq;
use fstp_prop::{check, prop_assert};

/// The machine setup with every proposal left in DRAFT.
fn all_drafts() -> ReviewSetup {
    let mut setup = machine_setup();
    for d in &mut setup.drafts {
        d.submit = false;
    }
    setup
}

/// `step` with its `Submit` declaration replaced by `declaration`.
fn declaring(mut step: Step, declaration: Option<ApplicantDeclaration>) -> Step {
    if let Command::Submit { declaration: d, .. } = &mut step.cmd {
        *d = declaration;
    }
    step
}

/// The lead of `proposal` in `setup`.
fn lead_of(setup: &ReviewSetup, proposal: ProposalId) -> fstp_domain::id::AccountId {
    setup
        .drafts
        .iter()
        .find(|d| d.proposal == proposal)
        .map(|d| d.lead)
        .unwrap()
}

/// R-SB-05: the published calls of the setup freeze the current rules
/// version, which requires the declaration.
#[test]
fn r_sb_05_a_call_published_now_freezes_the_declaration_rules() {
    let s = scenario_from(&all_drafts(), review_truth(machine_accounts())).unwrap();
    let call = fstp_domain::programme::call(&s.state().core, CallId::from_raw(1)).unwrap();
    assert_eq!(call.rules(), Some(RulesVersion::CURRENT));
    assert!(call.requires_applicant_declaration());
    assert!(RulesVersion::CURRENT >= RulesVersion::APPLICANT_DECLARATION);
}

/// R-SB-05: the `Submitted` record and the projection hold the declaration
/// with its wording version, exactly as submitted.
#[test]
fn r_sb_05_submission_records_the_declaration_and_its_wording_version() {
    let setup = all_drafts();
    let mut s = scenario_from(&setup, review_truth(machine_accounts())).unwrap();
    let wording = DECLARATION;
    let step = declaring(
        submit(lead_of(&setup, PR4), PR4, plan_of(PR4), false),
        Some(wording),
    );
    let records = run_records(&mut s, &step, T0)
        .unwrap()
        .unwrap_or_else(|r| panic!("Submit refused: {r}"));
    assert!(records.iter().any(|r| matches!(
        r,
        Record::Submitted { proposal, declaration, .. }
            if *proposal == PR4 && *declaration == Some(wording)
    )));
    let view = fstp_domain::view::submission(&s.state().core, PR4).unwrap();
    assert_eq!(view.declaration, Some(wording));
}

/// R-SB-05: a `Submit` without the declaration on a call whose frozen
/// rules version includes it is refused under R-SB-05, and the proposal
/// stays in DRAFT with no submission.
#[test]
fn r_sb_05_submit_without_the_declaration_is_refused() {
    let setup = all_drafts();
    let mut s = scenario_from(&setup, review_truth(machine_accounts())).unwrap();
    let step = declaring(submit(lead_of(&setup, PR4), PR4, plan_of(PR4), false), None);
    let refusal = run_records(&mut s, &step, T0)
        .unwrap()
        .expect_err("a submission without the declaration was accepted");
    assert_eq!(refusal.rule, RuleRef::Rsb05);
    let core = &s.state().core;
    assert_eq!(
        fstp_domain::view::proposal_state(core, PR4),
        Some(StateTag::Draft)
    );
    assert_eq!(fstp_domain::view::submission(core, PR4), None);
}

/// R-SB-05: a declaration whose wording version has no text is refused,
/// and the fold refuses a record that names one.
#[test]
fn r_sb_05_an_unknown_wording_version_is_never_recorded() {
    let setup = all_drafts();
    let start = scenario_from(&setup, review_truth(machine_accounts())).unwrap();
    for version in [0, 2, 7, u32::MAX] {
        let unknown = ApplicantDeclaration {
            wording: DeclarationWording(version),
        };
        let mut s = start.clone();
        let step = declaring(
            submit(lead_of(&setup, PR4), PR4, plan_of(PR4), false),
            Some(unknown),
        );
        let refusal = run_records(&mut s, &step, T0)
            .unwrap()
            .expect_err("a declaration of an unknown wording version was accepted");
        assert_eq!(refusal.rule, RuleRef::Rsb05);
        let mut state = s.state().core.clone();
        let r = fstp_domain::apply(
            &mut state,
            Seq::from_raw(u64::MAX),
            T0,
            &submitted(Some(unknown)),
        );
        assert_eq!(r, Err(fstp_domain::engine::FoldError::Inconsistent));
    }
}

/// The `Submitted` record of PR4 with `declaration`.
fn submitted(declaration: Option<ApplicantDeclaration>) -> Record {
    Record::Submitted {
        proposal: PR4,
        plan: plan_of(PR4),
        ethics: fstp_domain_testkit::r#gen::review::ethics(PR4, false),
        notice: fstp_domain_testkit::r#gen::review::NOTICE,
        declaration,
    }
}

/// R-SB-05 invariant: for any order of submissions, each with or without
/// a declaration of any wording version, no proposal that left DRAFT under
/// a call that requires the declaration lacks a recorded declaration and
/// wording version. A submission is accepted only when it declares the
/// current version.
#[test]
fn r_sb_05_no_submitted_proposal_lacks_its_declaration() {
    let setup = all_drafts();
    let start = scenario_from(&setup, review_truth(machine_accounts())).unwrap();
    check("r_sb_05_no_submitted_proposal_lacks_its_declaration", |g| {
        let mut s = start.clone();
        let mut order = vec![PR1, PR2, PR3, PR4];
        g.shuffle(&mut order);
        for p in order {
            let declaration = g.option(|g| ApplicantDeclaration {
                wording: DeclarationWording(g.u32_in(0..=2)),
            });
            g.note("submit", &(p, declaration));
            let step = declaring(
                submit(lead_of(&setup, p), p, plan_of(p), g.bool()),
                declaration,
            );
            let outcome = run_records(&mut s, &step, T0)?;
            prop_assert!(
                outcome.is_ok() == (declaration == Some(DECLARATION)),
                "R-SB-05: submit of {p:?} with {declaration:?} gave {outcome:?}"
            );
        }
        let core = &s.state().core;
        for p in [PR1, PR2, PR3, PR4] {
            let state = fstp_domain::view::proposal_state(core, p).unwrap();
            let created = fstp_domain::programme::call(core, call_of(&setup, p)).unwrap();
            if state != StateTag::Draft && created.requires_applicant_declaration() {
                let view = fstp_domain::view::submission(core, p);
                prop_assert!(
                    view.is_some_and(|v| v.declaration == Some(DECLARATION)),
                    "R-SB-05: {p:?} is {state:?} without a declaration: {view:?}"
                );
            }
        }
        Ok(())
    });
}

/// The call `proposal` was created in.
fn call_of(setup: &ReviewSetup, proposal: ProposalId) -> CallId {
    setup
        .drafts
        .iter()
        .find(|d| d.proposal == proposal)
        .map(|d| d.call)
        .unwrap()
}

/// R-SB-05: the fold refuses a `Submitted` record without the declaration
/// on a call that requires it, so a forged ledger cannot break the
/// invariant either.
#[test]
fn r_sb_05_fold_refuses_a_submission_without_the_declaration() {
    let s = scenario_from(&all_drafts(), review_truth(machine_accounts())).unwrap();
    let forged = submitted(None);
    let mut state = s.state().core.clone();
    let r = fstp_domain::apply(&mut state, Seq::from_raw(u64::MAX), T0, &forged);
    assert_eq!(r, Err(fstp_domain::engine::FoldError::Inconsistent));
    let mut state = s.state().core.clone();
    let honest = submitted(Some(DECLARATION));
    let r = fstp_domain::apply(&mut state, Seq::from_raw(u64::MAX), T0, &honest);
    assert_eq!(r, Ok(()));
}

/// R-SB-05: the transition to SUBMITTED folds only after a submission that
/// holds the declaration, so a ledger that omits the `Submitted` record
/// leaves the proposal in DRAFT.
#[test]
fn r_sb_05_fold_refuses_the_transition_without_the_submission() {
    let s = scenario_from(&all_drafts(), review_truth(machine_accounts())).unwrap();
    let mut state = s.state().core.clone();
    let r = fstp_domain::apply(&mut state, Seq::from_raw(u64::MAX), T0, &to_submitted());
    assert_eq!(r, Err(fstp_domain::engine::FoldError::Inconsistent));
    assert_eq!(
        fstp_domain::view::proposal_state(&state, PR4),
        Some(StateTag::Draft)
    );
}

/// The state before the first call of the setup is published, with that
/// call's publication and the next sequence number.
fn before_publication() -> (State, Record, u64) {
    let s = scenario_from(&all_drafts(), review_truth(machine_accounts())).unwrap();
    let mut state = State::genesis();
    let mut seq = 1u64;
    for record in records_of(&s).unwrap() {
        if matches!(record, Record::CallPublished { .. }) {
            return (state, record, seq);
        }
        fstp_domain::apply(&mut state, Seq::from_raw(seq), T0, &record).unwrap();
        seq += 1;
    }
    panic!("the setup publishes no call");
}

/// The transition of PR4 to SUBMITTED.
fn to_submitted() -> Record {
    Record::Transitioned(Transitioned {
        proposal: PR4,
        from: StateTag::Draft,
        to: StateTag::Submitted,
        row: Row::DraftToSubmitted,
        actor: Actor::Account(lead_of(&all_drafts(), PR4)),
        decision: None,
    })
}

/// R-SB-05: a call that is not published has frozen no rules version yet,
/// so the fold takes neither a submission nor the transition on it, with
/// or without a declaration. The refused records leave no submission, so
/// the proposal can still be submitted after the publication.
#[test]
fn r_sb_05_fold_refuses_a_submission_before_publication() {
    let (mut state, published, seq) = before_publication();
    let Record::CallPublished { call, .. } = published else {
        panic!("not a publication");
    };
    let setup = all_drafts();
    let created = Record::ProposalCreated {
        proposal: PR4,
        call,
        lead: lead_of(&setup, PR4),
        minor: false,
    };
    fstp_domain::apply(&mut state, Seq::from_raw(seq), T0, &created).unwrap();
    let s = scenario_from(&setup, review_truth(machine_accounts())).unwrap();
    let plan = records_of(&s)
        .unwrap()
        .into_iter()
        .find(|r| matches!(r, Record::PlanVersionRecorded(p) if p.proposal == PR4))
        .unwrap();
    fstp_domain::apply(&mut state, Seq::from_raw(seq + 1), T0, &plan).unwrap();
    for record in [
        submitted(None),
        submitted(Some(DECLARATION)),
        to_submitted(),
    ] {
        let r = fstp_domain::apply(&mut state, Seq::from_raw(seq + 2), T0, &record);
        assert_eq!(r, Err(fstp_domain::engine::FoldError::Inconsistent));
        assert_eq!(fstp_domain::view::submission(&state, PR4), None);
    }
}

/// R-SB-05: on a call published before issue 103 too, a proposal reaches
/// SUBMITTED only after its `Submitted` record. Only the declaration in
/// that record depends on the frozen rules.
#[test]
fn r_sb_05_a_legacy_call_also_needs_the_submission_record() {
    let s = scenario_from(&all_drafts(), review_truth(machine_accounts())).unwrap();
    let mut state = State::genesis();
    let mut seq = 1u64;
    for record in records_of(&s).unwrap() {
        let legacy = Record::from_json(&legacy_json(&record)).unwrap();
        fstp_domain::apply(&mut state, Seq::from_raw(seq), T0, &legacy).unwrap();
        seq += 1;
    }
    let r = fstp_domain::apply(&mut state, Seq::from_raw(seq), T0, &to_submitted());
    assert_eq!(r, Err(fstp_domain::engine::FoldError::Inconsistent));
    for record in [submitted(None), to_submitted()] {
        fstp_domain::apply(&mut state, Seq::from_raw(seq), T0, &record).unwrap();
        seq += 1;
    }
    let view = fstp_domain::view::submission(&state, PR4).unwrap();
    assert_eq!(view.declaration, None);
}

/// R-SB-05: a publication names no rules version, as before issue 103, or
/// one that a writer recorded: the first writer of the member recorded the
/// declaration rules. Any other version is refused, so none can exempt a
/// call from the declaration.
#[test]
fn r_sb_05_fold_refuses_a_rules_version_no_writer_recorded() {
    let (state, published, seq) = before_publication();
    let with = |version: Option<u16>| {
        let mut record = published.clone();
        if let Record::CallPublished { rules, .. } = &mut record {
            *rules = version.map(RulesVersion);
        }
        fstp_domain::apply(&mut state.clone(), Seq::from_raw(seq), T0, &record)
    };
    assert_eq!(with(None), Ok(()));
    assert_eq!(with(Some(RulesVersion::CURRENT.0)), Ok(()));
    for version in [0, 1, 2, 3, RulesVersion::CURRENT.0 + 1, u16::MAX] {
        assert_eq!(
            with(Some(version)),
            Err(fstp_domain::engine::FoldError::Inconsistent),
            "rules version {version}"
        );
    }
}

/// R-SB-05: production and the independent reference judge every
/// submission alike, with no declaration, the current version or an
/// unknown one, and the reference always gives a verdict.
#[test]
fn r_sb_05_production_and_reference_agree_on_the_declaration() {
    let setup = all_drafts();
    let start = ReviewWorld::from_setup(
        Backend::Production,
        review_truth(machine_accounts()),
        &setup,
        None,
    )
    .unwrap();
    check(
        "r_sb_05_production_and_reference_agree_on_the_declaration",
        |g| {
            let mut world = start.clone();
            let mut order = vec![PR1, PR2, PR3, PR4];
            g.shuffle(&mut order);
            for p in order {
                let declaration = g.option(|g| ApplicantDeclaration {
                    wording: DeclarationWording(g.u32_in(0..=2)),
                });
                g.note("submit", &(p, declaration));
                let step = declaring(
                    submit(lead_of(&setup, p), p, plan_of(p), g.bool()),
                    declaration,
                );
                let verdict = world.verdict(&step);
                prop_assert!(
                    verdict.accepts() == (declaration == Some(DECLARATION)),
                    "R-SB-05: the reference gave {verdict:?} for {declaration:?}"
                );
                if let Some(next) = judged(&world, &step) {
                    world = next?.0;
                }
            }
            Ok(())
        },
    );
}

/// R-SB-05: the reference requires the declaration only on a call whose
/// publication froze rules.
#[test]
fn r_sb_05_the_reference_asks_a_legacy_call_for_no_declaration() {
    let s = scenario_from(&machine_setup(), review_truth(machine_accounts())).unwrap();
    let mut now = RevView::new();
    let mut legacy = RevView::new();
    for record in records_of(&s).unwrap() {
        now.fold(&record).unwrap();
        legacy
            .fold(&Record::from_json(&legacy_json(&record)).unwrap())
            .unwrap();
    }
    let call = CallId::from_raw(1);
    assert!(now.calls.get(&call).unwrap().declares);
    assert!(!legacy.calls.get(&call).unwrap().declares);
}

/// The stored form of `record` as a ledger written before issue 103 holds
/// it: a `CallPublished` without `rules`, a `Submitted` without
/// `declaration`.
fn legacy_json(record: &Record) -> Value {
    let mut v = record.to_json();
    if let Value::Object(o) = &mut v {
        match o.get("type").and_then(Value::as_str) {
            Some("CallPublished") => {
                let _ = o.remove("rules");
            }
            Some("Submitted") => {
                let _ = o.remove("declaration");
            }
            _ => {}
        }
    }
    v
}

/// R-SB-05: a legacy ledger, whose calls froze no rules version and whose
/// submissions hold no declaration, decodes and folds from genesis. Each
/// record keeps its stored bytes when written again, and no declaration
/// is invented for its submissions.
#[test]
fn r_sb_05_legacy_ledger_replays_unchanged() {
    // The machine setup submits PR1 to PR3 and leaves PR4 in DRAFT.
    let s = scenario_from(&machine_setup(), review_truth(machine_accounts())).unwrap();
    let records = records_of(&s).unwrap();
    let mut state = State::genesis();
    let mut submissions = 0;
    for (i, record) in records.iter().enumerate() {
        let stored = legacy_json(record);
        let bytes = stored.to_canonical().unwrap();
        let decoded = Record::from_json(&fstp_json::parse(bytes.as_bytes()).unwrap())
            .unwrap_or_else(|e| panic!("legacy record {i} does not decode: {e:?}"));
        assert_eq!(
            decoded.to_json().to_canonical().unwrap(),
            bytes,
            "legacy record {i} changed its bytes"
        );
        match &decoded {
            Record::CallPublished { rules, .. } => assert_eq!(*rules, None),
            Record::Submitted { declaration, .. } => {
                assert_eq!(*declaration, None);
                submissions += 1;
            }
            _ => {}
        }
        let seq = Seq::from_raw(u64::try_from(i).unwrap().saturating_add(1));
        fstp_domain::apply(&mut state, seq, T0, &decoded)
            .unwrap_or_else(|e| panic!("legacy record {i} does not fold: {e:?}"));
    }
    assert_eq!(submissions, 3, "non-vacuity: the setup submits PR1 to PR3");
    for p in [PR1, PR2, PR3] {
        let view = fstp_domain::view::submission(&state, p).unwrap();
        assert_eq!(view.declaration, None, "{p:?}: no declaration is invented");
    }
    let call = fstp_domain::programme::call(&state, CallId::from_raw(1)).unwrap();
    assert!(!call.requires_applicant_declaration());
}
