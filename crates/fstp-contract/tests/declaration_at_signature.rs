//! `contracts.md` Declaration at signature (R-CT-02, I-30): the lead
//! repeats the applicant declaration before signing, bound to the
//! version being signed through its revision 0. A signature without it
//! is refused, and ledgers written before the rule replay unchanged.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code asserts on known-good values"
)]

use fstp_contract::{
    ContractCommand, ContractFoldError, ContractRecord, ContractRefusal, ContractStore, Digest,
    Party, PartyRole, Route, SignatureDeclaration, VersionState, apply, decide,
};
use fstp_domain::ContractTemplate;
use fstp_domain::id::{AccountId, ContractId, DecisionId, PlanVersionId, ProposalId};
use fstp_domain::proposal::DeclarationWording;
use fstp_prop::{Config, check_with, prop_assert, prop_assert_eq};

const LEAD: AccountId = AccountId::from_raw(11);
const GUARDIAN: AccountId = AccountId::from_raw(12);
const SIGNATORY: AccountId = AccountId::from_raw(13);
const PM: AccountId = AccountId::from_raw(14);
const C: ContractId = ContractId::from_raw(1);
const WORDING: DeclarationWording = DeclarationWording::CURRENT;

fn d(b: u8) -> Digest {
    Digest::from_bytes([b; 32])
}

fn run(store: &mut ContractStore, cmd: &ContractCommand, actor: AccountId) -> Vec<ContractRecord> {
    let records = decide(store, cmd, Some(actor)).unwrap();
    for r in &records {
        apply(store, r).unwrap();
    }
    records
}

/// Drafts and sends `version` with revision 0 `r0`, with a guardian.
fn sent(store: &mut ContractStore, version: u32, r0: Digest) {
    let parties = vec![
        Party::new("lead", PartyRole::Lead, LEAD),
        Party::new("guardian", PartyRole::Guardian, GUARDIAN),
        Party::new("signatory", PartyRole::Signatory, SIGNATORY),
    ];
    let draft = ContractCommand::Draft {
        contract: C,
        proposal: ProposalId::from_raw(7),
        version,
        template: ContractTemplate::Annexe6MouV1,
        plan: PlanVersionId::from_raw(3),
        determination: DecisionId::from_raw(4),
        parties,
        base: d(1),
    };
    run(store, &draft, PM);
    let send = ContractCommand::Send {
        contract: C,
        version,
        revision0: r0,
    };
    run(store, &send, PM);
}

fn sign(
    store: &ContractStore,
    version: u32,
    party: &str,
    rev: u8,
    declaration: Option<SignatureDeclaration>,
) -> ContractCommand {
    let base = *store
        .contract(C)
        .unwrap()
        .version(version)
        .unwrap()
        .revisions()
        .last()
        .unwrap();
    ContractCommand::ApplySignature {
        contract: C,
        version,
        party: party.to_owned(),
        route: Route::WalletQes,
        base_revision: base,
        revision: d(rev),
        signer_certificate: d(9),
        report: d(8),
        declaration,
    }
}

fn run_signed(
    store: &mut ContractStore,
    version: u32,
    party: &str,
    rev: u8,
    declaration: Option<SignatureDeclaration>,
    actor: AccountId,
) -> Vec<ContractRecord> {
    let cmd = sign(store, version, party, rev, declaration);
    run(store, &cmd, actor)
}

/// The declaration made for `version` of the contract.
fn bound(version: u32, revision0: Digest) -> Option<SignatureDeclaration> {
    Some(SignatureDeclaration {
        contract: C,
        version,
        revision0,
        wording: WORDING,
    })
}

/// A lead signature without the declaration is refused, and nothing is
/// recorded.
#[test]
fn r_ct_02_lead_signature_without_declaration_is_refused() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let before = store.clone();
    let cmd = sign(&store, 1, "lead", 20, None);
    assert_eq!(
        decide(&store, &cmd, Some(LEAD)),
        Err(ContractRefusal::DeclarationMissing)
    );
    assert_eq!(store, before);
}

/// The declaration names the version being signed. One made for an
/// earlier version does not carry over to its replacement.
#[test]
fn r_ct_02_declaration_for_another_version_is_refused() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    sent(&mut store, 2, d(3));
    let stale = sign(&store, 2, "lead", 20, bound(2, d(2)));
    assert_eq!(
        decide(&store, &stale, Some(LEAD)),
        Err(ContractRefusal::DeclarationNotBound)
    );
    let records = run_signed(&mut store, 2, "lead", 20, bound(2, d(3)), LEAD);
    assert_eq!(
        records.first(),
        Some(&ContractRecord::DeclarationConfirmed {
            contract: C,
            version: 2,
            party: "lead".to_owned(),
            revision0: d(3),
            wording: WORDING,
        })
    );
    assert!(matches!(
        records.get(1),
        Some(ContractRecord::SignatureApplied { version: 2, .. })
    ));
    assert_eq!(records.len(), 2);
    let v2 = store.contract(C).unwrap().version(2).unwrap();
    assert!(v2.declared("lead") && v2.signed("lead"));
}

/// Two versions may have the same revision 0. A declaration made for the
/// first one still does not serve the second.
#[test]
fn r_ct_02_declaration_for_a_version_with_equal_bytes_is_refused() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let first = bound(1, d(2));
    sent(&mut store, 2, d(2));
    let stale = sign(&store, 2, "lead", 20, first);
    assert_eq!(
        decide(&store, &stale, Some(LEAD)),
        Err(ContractRefusal::DeclarationNotBound)
    );
    let other = first.map(|x| SignatureDeclaration {
        contract: ContractId::from_raw(2),
        version: 2,
        ..x
    });
    let elsewhere = sign(&store, 2, "lead", 20, other);
    assert_eq!(
        decide(&store, &elsewhere, Some(LEAD)),
        Err(ContractRefusal::DeclarationNotBound)
    );
}

/// R-SB-05, ADR-036 section 10: a new declaration names the current
/// wording version only, and the fold refuses a recorded version without
/// a text and takes every known one.
#[test]
fn r_ct_02_declaration_names_a_known_wording_version() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let record = |wording| ContractRecord::DeclarationConfirmed {
        contract: C,
        version: 1,
        party: "lead".to_owned(),
        revision0: d(2),
        wording,
    };
    for n in [0, 2, u32::MAX] {
        let wording = DeclarationWording(n);
        assert!(!wording.is_known(), "non-vacuity: {n} has no text");
        let declaration = SignatureDeclaration {
            contract: C,
            version: 1,
            revision0: d(2),
            wording,
        };
        let cmd = sign(&store, 1, "lead", 20, Some(declaration));
        assert_eq!(
            decide(&store, &cmd, Some(LEAD)),
            Err(ContractRefusal::DeclarationWordingUnknown)
        );
        assert_eq!(
            apply(&mut store.clone(), &record(wording)),
            Err(ContractFoldError::Inconsistent(
                ContractRefusal::DeclarationWordingUnknown
            ))
        );
    }
    for known in DeclarationWording::KNOWN {
        assert_eq!(apply(&mut store.clone(), &record(*known)), Ok(()));
    }
}

/// Only the lead declares: a guardian or signatory that sends a
/// declaration is refused, and signs without one.
#[test]
fn r_ct_02_other_parties_do_not_declare() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let guardian = sign(&store, 1, "guardian", 20, bound(1, d(2)));
    assert_eq!(
        decide(&store, &guardian, Some(GUARDIAN)),
        Err(ContractRefusal::DeclarationUnexpected)
    );
    let records = run_signed(&mut store, 1, "guardian", 20, None, GUARDIAN);
    assert_eq!(records.len(), 1);
    assert!(
        !store
            .contract(C)
            .unwrap()
            .version(1)
            .unwrap()
            .declared("guardian")
    );
    run_signed(&mut store, 1, "lead", 21, bound(1, d(2)), LEAD);
    let signatory = sign(&store, 1, "signatory", 22, bound(1, d(2)));
    assert_eq!(
        decide(&store, &signatory, Some(SIGNATORY)),
        Err(ContractRefusal::DeclarationUnexpected)
    );
    run_signed(&mut store, 1, "signatory", 22, None, SIGNATORY);
    assert_eq!(
        store.contract(C).unwrap().version(1).unwrap().state(),
        VersionState::Effective
    );
}

/// A ledger written before the rule holds lead signatures without a
/// declaration. It replays unchanged, and no declaration is invented.
#[test]
fn r_ct_02_legacy_signature_without_declaration_replays() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let legacy = ContractRecord::SignatureApplied {
        contract: C,
        version: 1,
        party: "lead".to_owned(),
        route: Route::WalletQes,
        revision: 1,
        revision_digest: d(20),
        signer_certificate: d(9),
        report: d(8),
    };
    assert_eq!(apply(&mut store, &legacy), Ok(()));
    let v = store.contract(C).unwrap().version(1).unwrap();
    assert!(v.signed("lead"));
    assert!(!v.declared("lead"));
}

/// The fold refuses a declaration record that `decide` never writes: the
/// wrong revision 0, a party that does not declare, a repeat, or one
/// after the signature.
#[test]
fn r_ct_02_fold_refuses_unbound_declaration_records() {
    let mut store = ContractStore::default();
    sent(&mut store, 1, d(2));
    let rec = |party: &str, revision0: Digest| ContractRecord::DeclarationConfirmed {
        contract: C,
        version: 1,
        party: party.to_owned(),
        revision0,
        wording: WORDING,
    };
    let refused = |r| Err(ContractFoldError::Inconsistent(r));
    assert_eq!(
        apply(&mut store.clone(), &rec("lead", d(3))),
        refused(ContractRefusal::DeclarationNotBound)
    );
    assert_eq!(
        apply(&mut store.clone(), &rec("guardian", d(2))),
        refused(ContractRefusal::DeclarationUnexpected)
    );
    let mut repeat = store.clone();
    assert_eq!(apply(&mut repeat, &rec("lead", d(2))), Ok(()));
    assert_eq!(
        apply(&mut repeat, &rec("lead", d(2))),
        refused(ContractRefusal::DeclarationUnexpected)
    );
    run_signed(&mut store, 1, "lead", 20, bound(1, d(2)), LEAD);
    assert_eq!(
        apply(&mut store, &rec("lead", d(2))),
        refused(ContractRefusal::DeclarationUnexpected)
    );
}

/// Property: under any sequence of sends, redrafts and signatures, every
/// accepted lead signature comes with a declaration bound to revision 0
/// of the version it signs.
#[test]
fn r_ct_02_every_lead_signature_has_a_bound_declaration() {
    check_with(
        "r_ct_02_every_lead_signature_has_a_bound_declaration",
        Config::default().with_cases(256),
        |g| {
            let mut store = ContractStore::default();
            let mut version = 1;
            sent(&mut store, version, d(g.u8_in(0..=3)));
            for _ in 0..g.usize_in(1..=12) {
                let v = store.contract(C).unwrap().version(version).unwrap();
                let r0 = *v.revisions().first().unwrap();
                if g.usize_in(0..=4) == 0 && v.state() != VersionState::Effective {
                    version += 1;
                    let next = d(g.u8_in(0..=3));
                    if decide(
                        &store,
                        &ContractCommand::Draft {
                            contract: C,
                            proposal: ProposalId::from_raw(7),
                            version,
                            template: ContractTemplate::Annexe6MouV1,
                            plan: PlanVersionId::from_raw(3),
                            determination: DecisionId::from_raw(4),
                            parties: v.parties().to_vec(),
                            base: d(1),
                        },
                        Some(PM),
                    )
                    .is_err()
                    {
                        version -= 1;
                        continue;
                    }
                    sent(&mut store, version, next);
                    continue;
                }
                let party = *g.pick(&["lead", "guardian", "signatory"]);
                let actor = match party {
                    "lead" => LEAD,
                    "guardian" => GUARDIAN,
                    _ => SIGNATORY,
                };
                let declaration = match g.usize_in(0..=3) {
                    0 => None,
                    1 => bound(
                        u32::from(g.u8_in(1..=u8::try_from(version).unwrap())),
                        d(g.u8_in(0..=3)),
                    ),
                    _ => bound(version, r0),
                };
                let cmd = sign(&store, version, party, g.u8_in(10..=250), declaration);
                let Ok(records) = decide(&store, &cmd, Some(actor)) else {
                    continue;
                };
                for r in &records {
                    apply(&mut store, r).map_err(|e| format!("fold refused {r:?}: {e:?}"))?;
                }
                for (i, r) in records.iter().enumerate() {
                    if let ContractRecord::SignatureApplied { party, version, .. } = r
                        && party == "lead"
                    {
                        let prior = i.checked_sub(1).and_then(|j| records.get(j));
                        prop_assert_eq!(
                            prior,
                            Some(&ContractRecord::DeclarationConfirmed {
                                contract: C,
                                version: *version,
                                party: "lead".to_owned(),
                                revision0: r0,
                                wording: WORDING,
                            }),
                            "lead signature without a bound declaration"
                        );
                    }
                }
                for v in store.contract(C).unwrap().versions() {
                    prop_assert!(
                        !v.signed("lead") || v.declared("lead"),
                        "version {} signed by the lead without a declaration",
                        v.number
                    );
                }
            }
            Ok(())
        },
    );
}
