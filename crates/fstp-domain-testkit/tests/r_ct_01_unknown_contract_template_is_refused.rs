//! R-CT-01, P-29, ADR-039 (issue 122): a policy names a contract template
//! that has a text. An unknown id, an unknown version and a value that
//! does not read are refused where a policy is stored, and again when a
//! call is published. A call keeps the template it froze (I-12).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fstp_domain::ContractTemplate;
use fstp_domain::command::{Actor, Command, Ctx, Via};
use fstp_domain::contract_template::of_call;
use fstp_domain::id::{CommandId, PolicyVersionId};
use fstp_domain::oracle::Answers;
use fstp_domain::policy::{OpaqueValue, ParamId, PolicyVersion, head};
use fstp_domain::record::Record;
use fstp_domain::refusal::{Refusal, RefusalDetail, RefusalReason, RuleRef};
use fstp_domain::time::Timestamp;
use fstp_domain_testkit::r#gen::policy::p29;
use fstp_domain_testkit::r#gen::review::run_records;
use fstp_domain_testkit::r#gen::roster::{
    P1, STAFF_PM, SodSetup, T0, call, edit_policy, publish, sod_truth,
};
use fstp_domain_testkit::r#gen::twin::witness_run;
use fstp_domain_testkit::scenario::Scenario;

/// P-29 values that name no known template.
const UNKNOWN: [&str; 5] = [
    r#"{"instrument":"mou","template":{"id":"annexe-7","version":1}}"#,
    r#"{"instrument":"mou","template":{"id":"annexe-6-mou","version":99}}"#,
    r#"{"instrument":"mou"}"#,
    r#""annexe-6-mou""#,
    "null",
];

fn set(v: &mut PolicyVersion, json: &str) {
    let value = OpaqueValue::from_value(&fstp_json::parse_str(json).unwrap()).unwrap();
    v.frozen.opaque.insert(ParamId::P29, value);
}

fn unknown() -> Refusal {
    Refusal::new(RuleRef::Param(ParamId::P29), RefusalReason::InvalidValue)
        .naming(RefusalDetail::ContractTemplateUnknown)
}

/// A programme with call 1 approved, and `published` when asked.
fn world(published: bool) -> Scenario {
    let mut setup = SodSetup::one(1, &[1]);
    if published {
        setup.published = vec![call(1)];
    }
    let mut s = Scenario::new(sod_truth()).unwrap();
    for step in setup.steps().unwrap() {
        run_records(&mut s, &step, T0).unwrap().unwrap();
    }
    s
}

/// R-CT-01: neither a new programme nor an edit stores an unknown template.
#[test]
fn r_ct_01_a_policy_with_an_unknown_template_is_not_stored() {
    for bad in UNKNOWN {
        let mut s = Scenario::new(sod_truth()).unwrap();
        let mut create = SodSetup::one(1, &[]).steps().unwrap().remove(0);
        let Command::CreateProgramme { policy } = &mut create.cmd else {
            panic!("the setup starts with the programme");
        };
        set(policy, bad);
        let got = run_records(&mut s, &create, T0).unwrap();
        assert_eq!(got, Err(unknown()), "{bad}");

        let mut s = world(true);
        let base = head(&s.state().core, P1).unwrap().clone();
        let edit = edit_policy(&base, PolicyVersionId::from_raw(9_001), |v| set(v, bad));
        let got = run_records(&mut s, &edit, T0).unwrap();
        assert_eq!(got, Err(unknown()), "{bad}");
        assert_eq!(head(&s.state().core, P1).unwrap().id, base.id);
    }
}

/// R-CT-01: a policy stored before the rule publishes nothing while its
/// template is unknown, and publishes once it is known.
#[test]
fn r_ct_01_a_call_on_an_unknown_template_is_not_published() {
    let s = world(false);
    let decide = |json: &str| {
        let mut entries = s.entries().unwrap();
        for e in &mut entries {
            if let fstp_engine::Record::Core(Record::PolicyVersionRecorded { version, .. }) =
                &mut e.record
            {
                set(version, json);
            }
        }
        let state = fstp_engine::replay(&entries).unwrap().core;
        let ctx = Ctx {
            now: Timestamp::from_micros(T0.micros() + 1),
            actor: Actor::Account(STAFF_PM),
            command: CommandId::from_bytes([0x29; 16]),
            via: Via::Web,
            tenant_admin: false,
            second_tenant_admin: None,
            binds_tenant_admin: false,
        };
        fstp_domain::decide(&state, &publish(call(1)).cmd, &ctx, &Answers::new())
    };
    for bad in UNKNOWN {
        assert_eq!(decide(bad), Err(unknown()), "{bad}");
    }
    let known = p29(ContractTemplate::Annexe6MouV2).unwrap();
    assert!(decide(known.as_str()).is_ok());
}

/// R-CT-01, I-12: an edit of P-29 after publication reaches no published
/// call, so its contracts keep their template.
#[test]
fn r_ct_01_an_edit_after_publication_keeps_the_template_of_the_call() {
    let mut s = world(true);
    let frozen = of_call(&s.state().core, call(1)).unwrap();
    let other = *ContractTemplate::KNOWN
        .iter()
        .find(|t| **t != frozen)
        .unwrap();
    let base = head(&s.state().core, P1).unwrap().clone();
    let value = p29(other).unwrap();
    let edit = edit_policy(&base, PolicyVersionId::from_raw(9_001), |v| {
        set(v, value.as_str())
    });
    run_records(&mut s, &edit, T0).unwrap().unwrap();
    assert_eq!(of_call(&s.state().core, call(1)), Some(frozen));
}

/// R-CT-01, NOTE 8: a deferred proposal that re-entered a later call keeps
/// the template of its original call. In the twin witness, the policy of
/// the two calls names two templates.
#[test]
fn r_ct_01_a_deferred_proposal_keeps_its_original_template() {
    use fstp_domain::contract_template::of_proposal;
    use fstp_domain_testkit::r#gen::money::PB;
    let w = witness_run().unwrap();
    assert_eq!(w.ghost.call_of(PB), call(2), "PB re-entered call 2");
    let core = &w.pair.b.observed.core;
    let (first, second) = (of_call(core, call(1)), of_call(core, call(2)));
    assert!(first.is_some() && second.is_some());
    assert_ne!(first, second, "non-vacuity: the calls froze two templates");
    assert_eq!(of_proposal(core, PB), first);
}
