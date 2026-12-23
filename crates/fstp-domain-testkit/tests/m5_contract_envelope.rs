//! The `Contract` envelope through the reference driver (M5 design
//! sections 3.1 and 4.1, lane L-CON; I-23, I-30, R-CT-01).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use fstp_contract_core::{ContractCommand, ContractRecord, Digest, Party, PartyRole, Route};
use fstp_domain::ContractTemplate;
use fstp_domain::command::{Actor, ContractEvent, Ctx, SystemCause, Via};
use fstp_domain::engine::FoldError;
use fstp_domain::id::{
    AccountId, BindingId, CommandId, ContentDigest, ContractId, DecisionId, PlanVersionId,
    ProposalId, VaultEpoch,
};
use fstp_domain::oracle::{Answer, OracleDown, Query};
use fstp_domain::proposal::DeclarationWording;
use fstp_domain::refusal::{Refusal, RefusalReason, RuleRef};
use fstp_domain::rules::ParamId;
use fstp_domain::time::Timestamp;
use fstp_domain_testkit::r#gen::money::PB;
use fstp_domain_testkit::r#gen::review::run_records;
use fstp_domain_testkit::r#gen::roster::{A, SodSetup, T0, call, draft as draft_step, sod_truth};
use fstp_domain_testkit::r#gen::twin::witness_run;
use fstp_domain_testkit::scenario::Scenario;
use fstp_engine::{
    Command, Engine, EngineState, EnvelopeKind, ExecError, IdentityOracle, Record, apply_in,
    envelope_from_json, finish,
};
use fstp_json::{FromJson, ToJson};
use fstp_ledger::{MemStore, RecordStore, Seq};

const PM: AccountId = AccountId::from_raw(31);
const LEAD: AccountId = AccountId::from_raw(32);
const SIGNATORY: AccountId = AccountId::from_raw(33);
const C: ContractId = ContractId::from_raw(41);
const P: ProposalId = ProposalId::from_raw(42);

struct Vault;

impl IdentityOracle for Vault {
    fn ask(&self, _q: &Query) -> Result<Answer, OracleDown> {
        Ok(Answer {
            holds: true,
            accounts: None,
            epoch: VaultEpoch::from_raw(0),
            digest: ContentDigest::from_bytes([0; 32]),
        })
    }

    fn epoch(&self) -> Result<VaultEpoch, OracleDown> {
        Ok(VaultEpoch::from_raw(0))
    }
}

fn ctx(n: u8, actor: AccountId) -> Ctx {
    Ctx {
        now: Timestamp::from_micros(2_000_000 + i64::from(n)),
        actor: Actor::Account(actor),
        command: CommandId::from_bytes([n; 16]),
        via: Via::Web,
        tenant_admin: false,
        second_tenant_admin: None,
        binds_tenant_admin: false,
    }
}

/// An engine whose core holds proposal P as a draft in the published call 1.
fn world() -> Engine<MemStore<Record>, Vault> {
    let mut setup = SodSetup::one(1, &[1]);
    setup.published = vec![call(1)];
    let mut s = Scenario::new(sod_truth()).unwrap();
    for step in setup.steps().unwrap() {
        run_records(&mut s, &step, T0).unwrap().unwrap();
    }
    let step = draft_step(A, P, call(1), BindingId::from_raw(9_001), false);
    run_records(&mut s, &step, T0).unwrap().unwrap();
    let (store, _, _) = s.into_parts().0.into_parts();
    Engine::open(store, Vault).unwrap()
}

/// The template call 1 froze.
fn frozen(state: &EngineState) -> ContractTemplate {
    fstp_domain::contract_template::of_call(&state.core, call(1)).unwrap()
}

/// A known template other than `t`.
fn other(t: ContractTemplate) -> ContractTemplate {
    *ContractTemplate::KNOWN.iter().find(|k| **k != t).unwrap()
}

/// The refusal of a draft on a template its call did not freeze.
fn wrong_template() -> Refusal {
    Refusal::new(RuleRef::Param(ParamId::P29), RefusalReason::InvalidValue)
}

/// The first version of contract C for P, from `template`.
fn draft_from(template: ContractTemplate) -> ContractCommand {
    ContractCommand::Draft {
        contract: C,
        proposal: P,
        version: 1,
        template,
        plan: PlanVersionId::from_raw(3),
        determination: DecisionId::from_raw(4),
        parties: vec![
            Party::new("lead", PartyRole::Lead, LEAD),
            Party::new("signatory", PartyRole::Signatory, SIGNATORY),
        ],
        base: Digest::from_bytes([1; 32]),
    }
}

/// I-23, M5 design 4.1: a contract command appends its records under the
/// `contract` member, and they replay into the contract store.
#[test]
fn i23_contract_records_append_and_replay() {
    let mut engine = world();
    let draft = draft_from(frozen(engine.state()));
    engine
        .execute(Command::Contract(draft), ctx(1, PM))
        .unwrap();
    let mut entries = Vec::new();
    engine
        .store()
        .read(Seq::ZERO, usize::MAX, &mut entries)
        .unwrap();
    let last = entries.last().unwrap();
    let json = last.record.to_json();
    let (kind, _) = envelope_from_json(&json).unwrap();
    assert_eq!(kind, EnvelopeKind::Contract);
    assert_eq!(kind.member(), "contract");
    assert_eq!(Record::from_json(&json).unwrap(), last.record);
    let replayed = fstp_engine::replay(&entries).unwrap();
    assert_eq!(replayed.contracts, engine.state().contracts);
    assert!(replayed.contracts.contract(C).is_some());
}

/// I-30, `contracts.md` Rules: sending a contract asks the grant
/// preconditions, so a proposal the core does not hold in NEGOTIATION
/// cannot be sent; nothing is appended.
#[test]
fn i30_send_needs_the_grant_preconditions() {
    let mut engine = world();
    let draft = draft_from(frozen(engine.state()));
    engine
        .execute(Command::Contract(draft), ctx(1, PM))
        .unwrap();
    let send = ContractCommand::Send {
        contract: C,
        version: 1,
        revision0: Digest::from_bytes([2; 32]),
    };
    let e = engine.execute(Command::Contract(send), ctx(2, PM));
    assert!(matches!(e, Err(ExecError::Refused(_))), "{e:?}");
}

/// I-30, M5 design 4.1: the fold refuses a `ContractEffective` whose
/// entry holds no core `ContractFactRecorded` of the same contract.
#[test]
fn i30_effective_without_core_fact_is_refused_by_the_fold() {
    let mut state = world().state().clone();
    let records =
        fstp_contract_core::decide(&state.contracts, &draft_from(frozen(&state)), Some(PM))
            .unwrap();
    for r in &records {
        apply_in(
            &mut state,
            Seq::from_raw(1_001),
            Timestamp::from_micros(2_000_010),
            Some([1; 16]),
            &Record::Contract(r.clone()),
        )
        .unwrap();
    }
    finish(&mut state).unwrap();
    let effective = Record::Contract(ContractRecord::Effective {
        contract: C,
        version: 1,
        final_digest: Digest::from_bytes([3; 32]),
    });
    let mut copy = state.clone();
    assert_eq!(
        apply_in(
            &mut copy,
            Seq::from_raw(1_002),
            Timestamp::from_micros(2_000_011),
            Some([2; 16]),
            &effective
        ),
        Err(FoldError::Inconsistent)
    );
    // The composed core command is the contract port's System fact.
    let (core, system) = fstp_engine::contract::contract_fact(P, C, &ctx(3, PM));
    assert_eq!(
        core,
        fstp_domain::Command::ContractFact {
            proposal: P,
            contract: C,
            event: ContractEvent::Effective
        }
    );
    assert_eq!(system.actor, Actor::System(SystemCause::ContractPort));
}

/// R-CT-02, `contracts.md` Declaration at signature: a declaration folds
/// only with the matching signature later in its entry. An entry that
/// holds the declaration alone, or with another party's signature, is
/// refused when it closes. A signature alone still replays.
#[test]
fn r_ct_02_declaration_needs_its_signature_in_the_same_entry() {
    const GUARDIAN: AccountId = AccountId::from_raw(34);
    let digest = |n| Digest::from_bytes([n; 32]);
    let fold = |state: &mut EngineState, entry: u8, records: &[ContractRecord]| {
        for r in records {
            apply_in(
                state,
                Seq::from_raw(1_000 + u64::from(entry)),
                Timestamp::from_micros(2_000_000 + i64::from(entry)),
                Some([entry; 16]),
                &Record::Contract(r.clone()),
            )?;
        }
        Ok(())
    };
    let mut sent = world().state().clone();
    let mut draft = draft_from(frozen(&sent));
    if let ContractCommand::Draft { parties, .. } = &mut draft {
        parties.insert(1, Party::new("guardian", PartyRole::Guardian, GUARDIAN));
    }
    let drafted = fstp_contract_core::decide(&sent.contracts, &draft, Some(PM)).unwrap();
    fold(&mut sent, 1, &drafted).unwrap();
    let send = ContractRecord::Sent {
        contract: C,
        version: 1,
        revision0: digest(2),
    };
    fold(&mut sent, 2, &[send]).unwrap();
    finish(&mut sent).unwrap();

    let declared = ContractRecord::DeclarationConfirmed {
        contract: C,
        version: 1,
        party: "lead".to_owned(),
        revision0: digest(2),
        wording: DeclarationWording::CURRENT,
    };
    let signed = |party: &str| ContractRecord::SignatureApplied {
        contract: C,
        version: 1,
        party: party.to_owned(),
        route: Route::WalletQes,
        revision: 1,
        revision_digest: digest(3),
        signer_certificate: digest(4),
        report: digest(5),
    };
    let entry = |records: &[ContractRecord]| {
        let mut state = sent.clone();
        fold(&mut state, 3, records)?;
        finish(&mut state)
    };
    assert_eq!(entry(&[declared.clone(), signed("lead")]), Ok(()));
    assert_eq!(entry(&[signed("lead")]), Ok(()));
    assert_eq!(
        entry(std::slice::from_ref(&declared)),
        Err(FoldError::Inconsistent)
    );
    assert_eq!(
        entry(&[declared.clone(), signed("guardian")]),
        Err(FoldError::Inconsistent)
    );
    // The signature of the next entry comes too late.
    let mut state = sent.clone();
    fold(&mut state, 3, &[declared]).unwrap();
    assert_eq!(
        fold(&mut state, 4, &[signed("lead")]),
        Err(FoldError::Inconsistent)
    );
}

/// R-CT-01, ADR-039: a draft names the template its call froze. A draft
/// on another template is refused and appends nothing.
#[test]
fn r_ct_01_a_draft_on_another_template_is_refused() {
    let mut engine = world();
    let head = engine.head();
    let t = frozen(engine.state());
    let e = engine.execute(Command::Contract(draft_from(other(t))), ctx(1, PM));
    assert_eq!(e, Err(ExecError::Refused(wrong_template())));
    assert_eq!(engine.head(), head, "nothing is appended");
    engine
        .execute(Command::Contract(draft_from(t)), ctx(1, PM))
        .unwrap();
    let c = engine.state().contracts.contract(C).unwrap();
    assert_eq!(c.latest().unwrap().template(), t);
}

/// R-CT-01: a proposal the core does not hold has no call, so no template
/// governs it and no contract is drafted.
#[test]
fn r_ct_01_a_draft_for_an_unknown_proposal_is_refused() {
    let mut engine = world();
    let mut cmd = draft_from(frozen(engine.state()));
    if let ContractCommand::Draft { proposal, .. } = &mut cmd {
        *proposal = ProposalId::from_raw(9_999);
    }
    let e = engine.execute(Command::Contract(cmd), ctx(1, PM));
    assert_eq!(e, Err(ExecError::Refused(wrong_template())));
}

/// R-CT-01, I-23: replay refuses a record that names another template
/// than the frozen one, for the first version and for an amendment.
#[test]
fn r_ct_01_replay_refuses_a_record_on_another_template() {
    let start = world().state().clone();
    let t = frozen(&start);
    let fold = |state: &mut EngineState, n: u8, r: ContractRecord| {
        apply_in(
            state,
            Seq::from_raw(1_000 + u64::from(n)),
            Timestamp::from_micros(2_000_000 + i64::from(n)),
            Some([n; 16]),
            &Record::Contract(r),
        )
    };
    let drafted = |template, number| {
        let mut r = fstp_contract_core::decide(
            &EngineState::genesis().contracts,
            &draft_from(template),
            Some(PM),
        )
        .unwrap()
        .remove(0);
        if let ContractRecord::Drafted { version, .. } = &mut r {
            *version = number;
        }
        r
    };
    assert_eq!(
        fold(&mut start.clone(), 1, drafted(other(t), 1)),
        Err(FoldError::Inconsistent)
    );
    let mut sent = start;
    fold(&mut sent, 1, drafted(t, 1)).unwrap();
    let send = ContractRecord::Sent {
        contract: C,
        version: 1,
        revision0: Digest::from_bytes([2; 32]),
    };
    fold(&mut sent, 2, send).unwrap();
    assert_eq!(
        fold(&mut sent.clone(), 3, drafted(other(t), 2)),
        Err(FoldError::Inconsistent)
    );
    assert_eq!(fold(&mut sent, 3, drafted(t, 2)), Ok(()));
}

/// R-CT-01, `state-machine.md` NOTE 8: a deferred proposal that re-entered
/// call 2 drafts from the template of call 1, its original call.
#[test]
fn r_ct_01_a_deferred_proposal_drafts_from_its_original_call() {
    let state = witness_run().unwrap().pair.b.observed;
    let first = frozen(&state);
    let second = fstp_domain::contract_template::of_call(&state.core, call(2)).unwrap();
    assert_ne!(first, second, "non-vacuity: the calls froze two templates");
    let try_on = |template| {
        let mut cmd = draft_from(template);
        if let ContractCommand::Draft { proposal, .. } = &mut cmd {
            *proposal = PB;
        }
        let r = fstp_contract_core::decide(&state.contracts, &cmd, Some(PM))
            .unwrap()
            .remove(0);
        apply_in(
            &mut state.clone(),
            Seq::from_raw(1_000_000),
            Timestamp::from_micros(i64::MAX),
            Some([0xfe; 16]),
            &Record::Contract(r),
        )
    };
    assert_eq!(try_on(first), Ok(()));
    assert_eq!(try_on(second), Err(FoldError::Inconsistent));
}
