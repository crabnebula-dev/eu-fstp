//! The scenario seeds of the review and applicant specs (`e2e/review`,
//! `e2e/applicant`), built from genesis through production commands.
//!
//! A seed starts from a ledger that holds only the tenant's provisioning
//! and the invitation and acceptance of its second tenant admin, as
//! `tenant.invite_admin` and M3's enrolment append them. The two admins
//! first found the organisation through real onboarding and activation
//! (`found`, ADR-021), since nothing outside onboarding runs before. So
//! a scene holds only people who can exist once the organisation is
//! active. The seed then builds the synthetic SuperSAFE programme: the
//! `fstp-programme` fixture, compiled under the Horizon Europe profile,
//! with its P-09 wording stored as public texts first, as the creator
//! does (ADR-007). It runs every command through one of two production
//! paths:
//!
//! - **the API core**, `ApiCore::dispatch` with the actor's session, for
//!   every operation the registry routes and whose texts or projections a
//!   page reads later: the workspace, the submission, scores, ranking
//!   summaries, stage 2 questions and "no questions";
//! - **the engine**, `FakeEngine::environment`, for the commands no page
//!   route reaches in M4: the programme, its activation, role grants,
//!   calls, drafts, plans, assignments, declarations, the knock-out,
//!   admission, the stage 1 close and the cut-off rounds of change D5.
//!
//! Both paths run the domain's guards, so a seed that breaks a rule fails
//! with the refusal. Every persona gets a one-time enrolment link, as the
//! M3 invitation pages take it.
//!
//! Interim readings, pending Daniel and the lead:
//!
//! - The `irc_review` stage records its cut-off round through the engine.
//!   The API core's journal does not know a round recorded so, and
//!   `committee.round` fails closed on it. The committee journeys open,
//!   cast and record their rounds through the API core.
//! - P-01 has no criterion wording in the domain, so the pages label the
//!   criteria by number.

use std::collections::BTreeMap;

use fstp_api_core::decode::{Method as ApiMethod, decode_route};
use fstp_api_core::port::{LoginMethod, TextClass, TextOwner, TextStore};
use fstp_api_core::{Credential, OpResult, RequestHead};
use fstp_api_testkit::fake::fixture::World;
use fstp_domain::assignment::AssignmentKind;
use fstp_domain::command::{Command as Core, DeclarationSubject};
use fstp_domain::decision::Vote;
use fstp_domain::id::{
    AccountId, AssignmentId, BindingId, CallId, CommandId, ContentDigest, DecisionId, LlmConfigId,
    MilestoneId, OrganisationId, PlanVersionId, PolicyVersionId, ProgrammeId, ProposalId, TextId,
    TextRef,
};
use fstp_domain::policy::ModelRef;
use fstp_domain::proposal::{Milestone, PlanOrigin, Task};
use fstp_domain::roles::Role;
use fstp_domain::time::{Timestamp, ZoneName};
use fstp_domain_testkit::r#gen::review::{
    COORDINATOR, IRC, L1, L2, L3, L4, O1, O2, O3, R1, R2, R3, R4, assign, declare, tag,
};
use fstp_domain_testkit::r#gen::roster::{
    self, ADMIN, ADMIN_2, Flags, STAFF_DRAFTER, STAFF_PM, Step, add_staff, staff_bindings,
};
use fstp_domain_testkit::mc::life_model::{CHAIR, IRC2, admit, knock_out};
use fstp_domain_testkit::vault::GroundTruth;
use fstp_http::{Request, Response, StatusCode};
use fstp_json::{Array, Object, Value};
use fstp_ledger::MemStore;
use fstp_money::{Amount, Currency, NonNegAmount, PosAmount};

use crate::auth::AuthState;
use crate::control::email;
use crate::wire::{self, dec, obj};
use crate::{Inner, Site, SiteInfo};

pub(crate) mod fastflow;
pub(crate) mod postgrant;
pub(crate) mod setup;

/// The SuperSAFE programme of every seed.
const PROGRAMME: ProgrammeId = ProgrammeId::from_raw(1);
/// Its first policy version.
const VERSION: PolicyVersionId = PolicyVersionId::from_raw(1);
/// The call every seed's proposals are in.
const CALL: CallId = CallId::from_raw(1);
/// The later call of NOTE 7, published in the `irc_review` stage.
const FUTURE_CALL: CallId = CallId::from_raw(2);

/// ELFA, the second programme of the demo tenant, beside SuperSAFE
/// (ADR-036 section 9; Daniel, 2026-11-23).
const ELFA: ProgrammeId = ProgrammeId::from_raw(2);
/// Its first policy version.
const ELFA_VERSION: PolicyVersionId = PolicyVersionId::from_raw(2);
/// Its one call, published on the dates of SuperSAFE's first call.
const ELFA_CALL: CallId = CallId::from_raw(3);
/// The title of the ELFA call.
const ELFA_CALL_TITLE: &str = "ELFA open call 2026";
/// ELFA's programme manager: staff of its own, so every demo persona
/// keeps only its SuperSAFE roles (ADR-036 section 9).
const ELFA_PM: AccountId = AccountId::from_raw(0x0005_1700);
/// ELFA's call drafter.
const ELFA_DRAFTER: AccountId = AccountId::from_raw(0x0005_1701);
/// The decision id of the approval of the ELFA call's publication.
const ELFA_APPROVAL: DecisionId = DecisionId::from_raw(0x0005_1702);
/// The synthetic knock-out wording of ELFA, in P-09 order.
const ELFA_KNOCK_OUTS: [&str; 3] = [
    "Within the scope of the ELFA open call",
    "R&D as primary objective",
    "English",
];

/// One second, in microseconds.
const SECOND: i64 = 1_000_000;
/// One day, in microseconds.
const DAY: i64 = 86_400 * SECOND;
/// 2026-08-20T08:00:00Z: the programme and its people.
const T_SETUP: i64 = 1_787_212_800 * SECOND;
/// 2026-08-25T00:00:00Z: the call opens, more than the two months of P-81
/// before [`DEADLINE`].
const CALL_OPENS: i64 = 1_787_616_000 * SECOND;
/// 2026-10-29T11:00:00Z, noon in Brussels: the call deadline.
const DEADLINE: i64 = 1_793_271_600 * SECOND;
/// 2026-10-01T09:00:00Z: the drafts.
const T_DRAFT: i64 = 1_790_845_200 * SECOND;
/// 2026-10-20T09:00:00Z: the submissions.
const T_SUBMIT: i64 = 1_792_486_800 * SECOND;
/// 2026-10-29T13:00:00Z: the evaluation, after the deadline.
const T_EVAL: i64 = 1_793_278_800 * SECOND;
/// 2026-10-30T09:00:00Z: the cell clock once a seed is done.
const T_NOW: i64 = 1_793_350_800 * SECOND;

/// The title of the call every seed's proposals are in.
const CALL_TITLE: &str = "SuperSAFE open call 2026";

/// The P-21 primary model of the SuperSAFE fixture, which a publication pins.
const PRIMARY_MODEL: &str = "placeholder-model";

/// A Judging persona of the review specs (design section 2.1).
pub(crate) struct Persona {
    pub(crate) key: &'static str,
    pub(crate) account: AccountId,
    pub(crate) role: Role,
    pub(crate) organisation: Option<OrganisationId>,
    pub(crate) label: &'static str,
}

/// The cast of the review specs. R1 and R4 share organisation O1 (SoD-10).
const PERSONAS: [Persona; 8] = [
    Persona {
        key: "c1",
        account: COORDINATOR,
        role: Role::FstpCoordinator,
        organisation: None,
        label: "Coordinator C1",
    },
    Persona {
        key: "r1",
        account: R1,
        role: Role::CommitteeMember,
        organisation: Some(O1),
        label: "Committee member R1",
    },
    Persona {
        key: "r2",
        account: R2,
        role: Role::CommitteeMember,
        organisation: Some(O2),
        label: "Committee member R2",
    },
    Persona {
        key: "r3",
        account: R3,
        role: Role::CommitteeMember,
        organisation: Some(O3),
        label: "Committee member R3",
    },
    Persona {
        key: "r4",
        account: R4,
        role: Role::CommitteeMember,
        organisation: Some(O1),
        label: "Committee member R4",
    },
    Persona {
        key: "h1",
        account: CHAIR,
        role: Role::CommitteeChair,
        organisation: Some(O2),
        label: "Committee chair H1",
    },
    Persona {
        key: "i1",
        account: IRC,
        role: Role::IrcMember,
        organisation: None,
        label: "IRC member I1",
    },
    Persona {
        key: "i2",
        account: IRC2,
        role: Role::IrcMember,
        organisation: None,
        label: "IRC member I2",
    },
];

/// The programme manager M1 of every seed (design section 2.1): its key,
/// account and label. Interim, pending Daniel (design section 15.0,
/// 2026-10-31): the demo lists M1 beside the Judging personas, so a
/// person can sign in as the programme manager and reach the creator.
/// The seed grants the role with the staff bindings (`programme`), so M1
/// is not in [`PERSONAS`], whose grants that loop makes.
const PROGRAMME_MANAGER: (&str, AccountId, &str) = ("m1", STAFF_PM, "Programme manager M1");

/// The label of the persona with `key`, such as `Committee member R1`.
fn label_of_key(key: &str) -> &'static str {
    let extra = postgrant::label_of_key(key);
    if !extra.is_empty() {
        return extra;
    }
    if key == PROGRAMME_MANAGER.0 {
        return PROGRAMME_MANAGER.2;
    }
    PERSONAS
        .iter()
        .find(|p| p.key == key)
        .map_or("", |p| p.label)
}

/// One seeded proposal: its key, id, lead, minor flag and texts.
#[derive(Clone, Copy)]
struct Seeded {
    key: &'static str,
    proposal: ProposalId,
    lead: AccountId,
    minor: bool,
    title: &'static str,
    summary: &'static str,
    /// The requested amount, in cents (ADR-006).
    cents: i64,
}

/// The fifth lead, of proposal u.
const L5: AccountId = AccountId::from_raw(305);

/// The proposals of the review specs (design section 2.1, plus u).
const PROPOSALS: [Seeded; 5] = [
    Seeded {
        key: "x",
        proposal: ProposalId::from_raw(1001),
        lead: L1,
        minor: false,
        title: "Synthetic open sensor kit",
        summary: "A kit of open hardware sensors for air quality readings.",
        cents: 6_000_000,
    },
    Seeded {
        key: "z",
        proposal: ProposalId::from_raw(1002),
        lead: L2,
        minor: false,
        title: "Synthetic closed protocol bridge",
        summary: "A bridge between two proprietary chat protocols.",
        cents: 4_000_000,
    },
    Seeded {
        key: "w",
        proposal: ProposalId::from_raw(1003),
        lead: L3,
        minor: false,
        title: "Synthetic mesh router firmware",
        summary: "Free firmware for community mesh routers.",
        cents: 8_000_000,
    },
    Seeded {
        key: "v",
        proposal: ProposalId::from_raw(1004),
        lead: L4,
        minor: true,
        title: "Synthetic school data vault",
        summary: "A local data store for a school robotics club.",
        cents: 1_500_000,
    },
    Seeded {
        key: "u",
        proposal: ProposalId::from_raw(1005),
        lead: L5,
        minor: false,
        title: "Synthetic offline map tiles",
        summary: "Offline map tiles for disaster response volunteers.",
        cents: 3_000_000,
    },
];

/// The stages of `POST /test/scenario/review` (`e2e/review/contract.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReviewAt {
    Submitted,
    Stage1,
    Stage1Scored,
    Stage2,
    Ranked,
    RankedTie,
    IrcReview,
}

impl ReviewAt {
    pub(crate) fn parse(s: &str) -> Option<ReviewAt> {
        Some(match s {
            "submitted" => ReviewAt::Submitted,
            "stage1" => ReviewAt::Stage1,
            "stage1_scored" => ReviewAt::Stage1Scored,
            "stage2" => ReviewAt::Stage2,
            "ranked" => ReviewAt::Ranked,
            "ranked_tie" => ReviewAt::RankedTie,
            "irc_review" => ReviewAt::IrcReview,
            _ => return None,
        })
    }
}

/// A fresh P-11 handle: random bytes, so no two assignments share one and
/// none names its account (R-AN-01).
fn fresh_handle() -> Result<fstp_domain::id::Handle, String> {
    Ok(fstp_domain::id::Handle::from_bytes(wire::random::<16>()?))
}

/// The plan version of proposal `p`.
fn plan_of(p: ProposalId) -> PlanVersionId {
    PlanVersionId::from_raw(p.raw().saturating_add(5_000))
}

/// The id of the reviewer assignment of `who` on `p`.
fn assignment_of(p: ProposalId, who: AccountId, kind: AssignmentKind) -> AssignmentId {
    let k = u128::from(kind != AssignmentKind::Reviewer);
    AssignmentId::from_raw(
        70_000_000u128
            .saturating_add(p.raw().saturating_mul(10_000))
            .saturating_add(who.raw().saturating_mul(10))
            .saturating_add(k),
    )
}

/// The canary in the content of x (R-CF-02).
const CONTENT_CANARY: &str = "SYNTHETIC-CONTENT-CANARY-7f3a";

/// The deliberation canaries: the round's rationale and tie-break (R-IR-03).
const RATIONALE_CANARY: &str = "SYNTHETIC-DELIBERATION-RATIONALE-91c2";
const TIE_BREAK_CANARY: &str = "SYNTHETIC-DELIBERATION-TIEBREAK-4d8e";

/// The narrative of `s`. The content canary is in x's only.
fn narrative(s: &Seeded) -> String {
    let canary = if s.key == "x" {
        format!(" {CONTENT_CANARY}.")
    } else {
        String::new()
    };
    // M7 lane L-DEMO: the body is a synthetic corpus item (`crate::assess`).
    let body = crate::assess::corpus_narrative(s.key)
        .unwrap_or_else(|| "The work plan has three tasks over twelve months.".to_owned());
    format!("{}\n\n{body}{canary}", s.summary)
}

/// The work plan text of `s` (R-SB-01), stored beside its plan.
fn work_plan(s: &Seeded) -> String {
    format!(
        "Synthetic work plan for \"{}\": one task with one milestone, from design to a tested release.",
        s.title
    )
}

/// A domain text reference to `text` stored under `id`.
fn text_ref(id: u128, text: &str) -> TextRef {
    TextRef::new(
        TextId::from_raw(id),
        ContentDigest::from_bytes(fstp_crypto::sha256(text.as_bytes())),
    )
}

/// An EUR amount of `cents`.
fn eur(cents: i64) -> Result<Amount, String> {
    Amount::from_minor(cents, Currency::Eur).map_err(|e| format!("amount: {e:?}"))
}

/// The seeding run over one fresh cell state.
struct Seeder<'a> {
    inner: &'a Inner,
    now: i64,
    command: u32,
    cookies: BTreeMap<AccountId, Vec<u8>>,
}

impl Seeder<'_> {
    /// The next instant: one second later.
    fn tick(&mut self) -> Timestamp {
        self.now = self.now.saturating_add(SECOND);
        Timestamp::from_micros(self.now)
    }

    /// The instant the next step runs at, for a grant that starts with it
    /// (no backdating, design 2.6).
    fn next(&self) -> Timestamp {
        Timestamp::from_micros(self.now.saturating_add(SECOND))
    }

    /// Moves the seed's clock to `t`, if it is later.
    fn at(&mut self, t: i64) {
        if t > self.now {
            self.now = t;
        }
    }

    /// Runs `step` on the engine at the next instant.
    fn step(&mut self, step: &Step) -> Result<(), String> {
        let now = self.tick();
        self.command = self.command.saturating_add(1);
        let mut id = *b"fstp:e2e:seed\0\0\0";
        let n = self.command.to_be_bytes();
        for (slot, b) in id.iter_mut().skip(12).zip(n.iter()) {
            *slot = *b;
        }
        let ctx = step.ctx(now, CommandId::from_bytes(id));
        let before = self.inner.ports.engine.state().creator;
        let done = self
            .inner
            .ports
            .engine
            .setup_step(&step.cmd, ctx)
            .map(|_| ())
            .map_err(|e| format!("seed step {:?} by {:?}: {e}", step.cmd.kind(), step.actor));
        // A setup step may replay the ledger, which drops held values. The
        // shell holds them again, as a production cell does from its value
        // store, so the funding card keeps its saved values (ADR-036).
        let _ = self.inner.ports.engine.rehold(&before);
        done
    }

    /// Runs a command by `account` on the engine.
    fn by(&mut self, account: AccountId, cmd: Core) -> Result<(), String> {
        self.step(&Step::by(account, Flags::NONE, cmd))
    }

    /// Calls the API as `account`, with its session, at the next instant.
    async fn api(
        &mut self,
        account: AccountId,
        method: ApiMethod,
        path: &str,
        body: &Value,
    ) -> Result<Value, String> {
        let now = self.tick();
        self.inner.ports.clock.set(now);
        let cookie = match self.cookies.get(&account) {
            Some(c) => c.clone(),
            None => {
                let c = self
                    .inner
                    .ports
                    .sessions
                    .login(account, LoginMethod::Passkey)
                    .cookie;
                self.cookies.insert(account, c.clone());
                c
            }
        };
        let bytes = match body {
            Value::Null => Vec::new(),
            v => v.to_compact().into_bytes(),
        };
        let op = decode_route(method, path, &bytes).map_err(|e| format!("{path}: {e}"))?;
        let mut first = self
            .inner
            .core
            .dispatch(Credential::SessionCookie(cookie), &RequestHead::new(), op)
            .await;
        // A high-risk operation asks for a step-up (I-78). The seed plays
        // the person's confirmation in a fresh session, as the demo
        // sign-in does, and sends the operation again.
        if let Ok(OpResult::StepUpRequired(ch)) = &first {
            let l = self
                .inner
                .ports
                .sessions
                .login(account, LoginMethod::Passkey);
            self.inner
                .ports
                .step_up
                .approve(l.session, ch.action)
                .map_err(|e| format!("{path}: the step-up: {e:?}"))?;
            self.cookies.insert(account, l.cookie.clone());
            let op = decode_route(method, path, &bytes).map_err(|e| format!("{path}: {e}"))?;
            first = self
                .inner
                .core
                .dispatch(Credential::SessionCookie(l.cookie), &RequestHead::new(), op)
                .await;
        }
        match first {
            Ok(OpResult::Done { body, .. }) => Ok(fstp_json::ToJson::to_json(&body)),
            Ok(other) => Err(format!(
                "{path}: {}",
                fstp_json::ToJson::to_json(&other).to_compact()
            )),
            Err(e) => Err(format!(
                "{path}: {}",
                fstp_json::ToJson::to_json(&e).to_compact()
            )),
        }
    }

    /// Stores `text` as a public text of the programme and returns its
    /// domain reference.
    async fn public_text(&mut self, text: &str) -> Result<TextRef, String> {
        let r = self
            .inner
            .ports
            .texts
            .put(
                TextClass::Public,
                TextOwner::Programme(PROGRAMME),
                text.as_bytes(),
            )
            .await
            .map_err(|e| format!("text: {e:?}"))?;
        Ok(text_ref(r.0, text))
    }

    /// Stores `text` as a confidential text of `p` and returns its
    /// domain reference.
    async fn private_text(&mut self, p: ProposalId, text: &str) -> Result<TextRef, String> {
        let r = self
            .inner
            .ports
            .texts
            .put(
                TextClass::Confidential,
                TextOwner::Proposal(p),
                text.as_bytes(),
            )
            .await
            .map_err(|e| format!("text: {e:?}"))?;
        Ok(text_ref(r.0, text))
    }
}

/// The SuperSAFE policy of the seeds: the compiled fixture, with its P-09
/// wording stored as public texts first (ADR-007).
async fn supersafe(seed: &mut Seeder<'_>) -> Result<fstp_domain::policy::PolicyVersion, String> {
    let fixture = fstp_programme::supersafe_fixture().map_err(|e| format!("fixture: {e:?}"))?;
    let compiled = fstp_programme::compile(
        &fixture.spec,
        &fstp_programme::FunderProfile::horizon_europe(),
        fstp_programme::CompileIds::new(PROGRAMME, VERSION, None),
    )
    .map_err(|e| format!("compile: {e}"))?;
    let mut policy = compiled.policy;
    let wording: BTreeMap<u128, String> = match &fixture.spec.evaluation.p09_knock_outs {
        fstp_programme::Field::Set(k) => k
            .items()
            .iter()
            .map(|c| {
                let text = match &c.text {
                    fstp_programme::Narrative::Inline(s) => s.clone(),
                    fstp_programme::Narrative::Stored(_) => String::new(),
                };
                (c.id.raw(), text)
            })
            .collect(),
        fstp_programme::Field::Unset => return Err("the fixture sets no P-09".to_owned()),
    };
    for k in &mut policy.frozen.p09.0 {
        let text = wording
            .get(&k.id.raw())
            .cloned()
            .ok_or("a P-09 criterion has no wording")?;
        k.text = seed.public_text(&text).await?;
    }
    // ADR-035: a test that reads content through MCP opens P-75.
    if crate::assess::test_p75() {
        policy.frozen.p75 = fstp_domain::policy::AgentContentAccess::On;
    }
    // ADR-033: under `--assessor client` the programme names the
    // coordinator's connected agent as its P-21 provider.
    if let Some(model) = crate::assess::client_model() {
        let token = fstp_json::Value::from(fstp_findings::CLIENT_PROVIDER);
        policy.frozen.p21 = fstp_domain::policy::InferenceBinding {
            provider: fstp_domain::policy::OpaqueValue::from_value(&token)
                .map_err(|_| "the client provider token")?,
            primary: ModelRef(model),
            fallbacks: Vec::new(),
        };
    }
    Ok(policy)
}

/// The P-21 primary model of the scenes: the client's model under
/// `--assessor client` (ADR-033), else [`PRIMARY_MODEL`].
pub(crate) fn primary_model() -> String {
    crate::assess::client_model().unwrap_or_else(|| PRIMARY_MODEL.to_owned())
}

/// The vault of the review seeds: staff, personas and leads with their
/// own verified identities, and every lead but v's attested adult.
fn review_truth() -> GroundTruth {
    let mut t = GroundTruth::new();
    add_staff(&mut t);
    // ADR-036 section 9: ELFA's own staff, verified like the others.
    for a in [ELFA_PM, ELFA_DRAFTER] {
        t.set_identity(a, tag(a));
        t.verify(a);
    }
    for p in &PERSONAS {
        t.set_identity(p.account, tag(p.account));
        t.verify(p.account);
    }
    postgrant::truth(&mut t);
    t.set_identity(GUARDIAN, tag(GUARDIAN));
    t.verify(GUARDIAN);
    t.attest_adult(GUARDIAN, roster::LEAD_ADULT_FROM);
    for s in &PROPOSALS {
        t.set_identity(s.lead, tag(s.lead));
        t.verify(s.lead);
        if !s.minor {
            t.attest_adult(s.lead, roster::LEAD_ADULT_FROM);
        }
    }
    t
}

/// The account that signs for the organisation in every scene. It holds
/// both tenant-wide signatory roles (SoD-14, SoD-15, SoD-16) and no
/// programme role.
const ORG_SIGNATORY: AccountId = AccountId::from_raw(0x0005_1600);

/// Founds the organisation through real onboarding (ADR-021), as its two
/// tenant admins would through the onboarding pages: A1 grants both
/// signatory roles, saves every step and completes onboarding, then
/// requests the activation, and A2 approves it (SoD-07, SoD-14, SoD-15,
/// SoD-18). Nothing outside onboarding runs before this, so every scene
/// with a programme starts here.
async fn found(seed: &mut Seeder<'_>) -> Result<(), String> {
    seed.at(T_SETUP);
    for role in ["financial_signatory", "legal_signatory"] {
        seed.api(
            ADMIN,
            ApiMethod::Post,
            "/admin/signatories",
            &obj(vec![
                ("account", dec(ORG_SIGNATORY.raw())),
                ("role", role.into()),
            ]),
        )
        .await?;
    }
    let admins = [ADMIN, ADMIN_2];
    for name in fstp_api_testkit::harness::ONBOARDING_STEP_NAMES {
        if name == "payments" {
            seed.api(
                ADMIN,
                ApiMethod::Put,
                "/admin/settings/payment-mode",
                &obj(vec![("value", "record_only".into())]),
            )
            .await?;
        }
        let path = format!("/admin/onboarding/{name}");
        let view = seed.api(ADMIN, ApiMethod::Get, &path, &Value::Null).await?;
        let base = text_member(&view, "revision")?;
        let values = fstp_api_testkit::harness::onboarding_step_values(name, ADMIN, &admins);
        let saved = seed
            .api(
                ADMIN,
                ApiMethod::Put,
                &path,
                &obj(vec![("base", base.as_str().into()), ("values", values)]),
            )
            .await?;
        if text_member(&saved, "outcome")? != "validated" {
            return Err(format!("onboarding step {name}: {}", saved.to_compact()));
        }
    }
    seed.api(
        ADMIN,
        ApiMethod::Post,
        "/admin/onboarding/complete",
        &obj(vec![]),
    )
    .await?;
    seed.api(ADMIN, ApiMethod::Post, "/admin/activation", &obj(vec![]))
        .await?;
    let view = seed
        .api(ADMIN, ApiMethod::Get, "/admin/activation", &Value::Null)
        .await?;
    let request = text_member(&view, "request")?;
    seed.api(
        ADMIN_2,
        ApiMethod::Post,
        "/admin/activation/approval",
        &obj(vec![("request", request.as_str().into())]),
    )
    .await?;
    Ok(())
}

/// The text member `key` of the reply `v`.
fn text_member(v: &Value, key: &str) -> Result<String, String> {
    v.as_object()
        .and_then(|o| wire::str_member(o, key))
        .map(str::to_owned)
        .ok_or_else(|| format!("the reply has no {key}: {}", v.to_compact()))
}

/// The organisation founded (ADR-021), then the programme, its
/// activation, staff and Judging grants, and the two calls, the first
/// published with its deadline at `deadline`.
async fn programme(seed: &mut Seeder<'_>, deadline: i64) -> Result<(), String> {
    found(seed).await?;
    seed.at(T_SETUP);
    let policy = supersafe(seed).await?;
    seed.step(&Step::by(
        ADMIN,
        Flags::ADMIN,
        Core::CreateProgramme {
            policy: Box::new(policy),
        },
    ))?;
    funding_values(seed).await?;
    seed.step(&fstp_domain_testkit::activation::activation_step(PROGRAMME))?;
    let [pm, drafter] = staff_bindings(PROGRAMME);
    seed.step(&roster::grant(
        pm,
        STAFF_PM,
        PROGRAMME,
        Role::ProgrammeManager,
        seed.next(),
    ))?;
    seed.step(&roster::grant(
        drafter,
        STAFF_DRAFTER,
        PROGRAMME,
        Role::CallDrafter,
        seed.next(),
    ))?;
    for (i, p) in (0u128..).zip(PERSONAS.iter()) {
        let mut step = roster::grant(
            BindingId::from_raw(2_000u128.saturating_add(i)),
            p.account,
            PROGRAMME,
            p.role,
            seed.next(),
        );
        if let Core::GrantRole { organisation, .. } = &mut step.cmd {
            *organisation = p.organisation;
        }
        seed.step(&step)?;
    }
    let zone = ZoneName::new("Europe/Brussels").ok_or("zone")?;
    for c in [CALL, FUTURE_CALL] {
        let title = if c == CALL {
            CALL_TITLE
        } else {
            "SuperSAFE open call 2027"
        };
        let text = seed.public_text(title).await?;
        let (opens, deadline) = if c == CALL {
            (CALL_OPENS, deadline)
        } else {
            (
                deadline.saturating_add(30 * DAY),
                deadline.saturating_add(120 * DAY),
            )
        };
        seed.by(
            STAFF_DRAFTER,
            Core::DraftCall {
                call: c,
                programme: PROGRAMME,
                opens: Timestamp::from_micros(opens),
                deadline: Timestamp::from_micros(deadline),
                deadline_zone: zone.clone(),
                budget: NonNegAmount::new(eur(40_000_000)?).map_err(|e| format!("{e:?}"))?,
                text,
            },
        )?;
        seed.by(
            STAFF_PM,
            Core::ApproveCallPublication {
                call: c,
                decision: DecisionId::from_raw(c.raw().saturating_add(100)),
            },
        )?;
    }
    seed.by(STAFF_PM, publish(CALL))?;
    elfa(seed, CALL_OPENS, deadline).await
}

/// ELFA, the second programme of the demo tenant, beside SuperSAFE
/// (ADR-036 section 9; Daniel, 2026-11-23). Tenant admin A1 creates it
/// from the same fixture under its own ids and synthetic knock-out
/// wording, saves its funding card values and public slug before
/// activation, and its own staff draft, approve and publish one call
/// from `opens` to `deadline`. No demo persona gets an ELFA role.
async fn elfa(seed: &mut Seeder<'_>, opens: i64, deadline: i64) -> Result<(), String> {
    let mut policy = supersafe(seed).await?;
    policy.id = ELFA_VERSION;
    policy.programme = ELFA;
    policy.parent = None;
    for (k, text) in policy.frozen.p09.0.iter_mut().zip(ELFA_KNOCK_OUTS) {
        k.text = seed.public_text(text).await?;
    }
    seed.step(&Step::by(
        ADMIN,
        Flags::ADMIN,
        Core::CreateProgramme {
            policy: Box::new(policy),
        },
    ))?;
    save_fields(
        seed,
        ELFA,
        &[
            ("identity.name", "ELFA"),
            ("identity.public_slug", "elfa"),
            (
                "identity.narrative",
                "Synthetic text. ELFA gives financial support to third parties in its open calls.",
            ),
            (
                "identity.scope",
                "Synthetic text. The scope of the ELFA open calls.",
            ),
            ("funder.action_number", "101298715"),
            ("funder.action_acronym", "ELFA"),
            ("funder.coordinator_name", "CrabNebula Ltd."),
            ("funder.coordinator_contact", "privacy@crabnebula.dev"),
        ],
    )
    .await?;
    seed.step(&fstp_domain_testkit::activation::activation_step(ELFA))?;
    let [pm, drafter] = staff_bindings(ELFA);
    seed.step(&roster::grant(
        pm,
        ELFA_PM,
        ELFA,
        Role::ProgrammeManager,
        seed.next(),
    ))?;
    seed.step(&roster::grant(
        drafter,
        ELFA_DRAFTER,
        ELFA,
        Role::CallDrafter,
        seed.next(),
    ))?;
    let text = seed.public_text(ELFA_CALL_TITLE).await?;
    seed.by(
        ELFA_DRAFTER,
        Core::DraftCall {
            call: ELFA_CALL,
            programme: ELFA,
            opens: Timestamp::from_micros(opens),
            deadline: Timestamp::from_micros(deadline),
            deadline_zone: ZoneName::new("Europe/Brussels").ok_or("zone")?,
            budget: NonNegAmount::new(eur(40_000_000)?).map_err(|e| format!("{e:?}"))?,
            text,
        },
    )?;
    seed.by(
        ELFA_PM,
        Core::ApproveCallPublication {
            call: ELFA_CALL,
            decision: ELFA_APPROVAL,
        },
    )?;
    seed.by(ELFA_PM, publish(ELFA_CALL))
}

/// The funding card values of the demo's SuperSAFE programme, saved by
/// tenant admin A1 through `creator.save_fields` before activation (L-08,
/// ADR-036; Daniel, 2026-11-22): its name, its grant agreement number
/// 101342989 and its acronym. A grant agreement number is a public fact
/// of the action, not personal data. The coordinator's name and contact
/// come from the demo tenant's defaults (ADR-034 section 3).
async fn funding_values(seed: &mut Seeder<'_>) -> Result<(), String> {
    save_fields(
        seed,
        PROGRAMME,
        &[
            ("identity.name", "SuperSAFE"),
            ("funder.action_number", "101342989"),
            ("funder.action_acronym", "SuperSAFE"),
        ],
    )
    .await
}

/// Tenant admin A1 saves `values`, each a field key with its text, on the
/// creator draft of `programme` through `creator.save_fields`.
async fn save_fields(
    seed: &mut Seeder<'_>,
    programme: ProgrammeId,
    values: &[(&str, &str)],
) -> Result<(), String> {
    let rev = {
        let state = seed.inner.ports.engine.state();
        let r = state
            .creator
            .head(programme)
            .ok_or_else(|| format!("no draft of programme {}", programme.raw()))?;
        format!("{}.{}", r.seq(), r.entry().raw())
    };
    let field = |key: &str, value: &str| {
        obj(vec![
            ("field", Value::from(key)),
            ("value", Value::from(value)),
        ])
    };
    let fields = Value::Array(values.iter().map(|(k, v)| field(k, v)).collect::<Array>());
    seed.api(
        ADMIN,
        ApiMethod::Put,
        &format!("/programmes/{}/draft/fields", programme.raw()),
        &obj(vec![
            ("base", Value::from(rev.as_str())),
            ("fields", fields),
        ]),
    )
    .await
    .map(|_| ())
}

/// The publication of `c`, pinned to the P-21 primary model.
fn publish(c: CallId) -> Core {
    Core::PublishCall {
        call: c,
        config: LlmConfigId::from_raw(1),
        config_model: ModelRef(primary_model()),
    }
}

/// Drafts, plans, workspaces and submissions of `which`, each through
/// production: the draft and plan on the engine, the workspace and the
/// submission through the API, as the lead.
async fn submit(seed: &mut Seeder<'_>, which: &[Seeded]) -> Result<(), String> {
    draft(seed, which).await?;
    seed.at(T_SUBMIT);
    for s in which {
        submit_one(seed, s).await?;
    }
    Ok(())
}

/// Drafts, plans and workspaces of `which` (M7 lane L-DEMO split it from
/// [`submit`] for the `DRAFT` scene).
async fn draft(seed: &mut Seeder<'_>, which: &[Seeded]) -> Result<(), String> {
    seed.at(T_DRAFT);
    for (i, s) in (0u128..).zip(which.iter()) {
        seed.step(&roster::draft(
            s.lead,
            s.proposal,
            CALL,
            BindingId::from_raw(4_000u128.saturating_add(i)),
            s.minor,
        ))?;
        if s.minor {
            // A minor lead's draft gets its guardian (state-machine NOTE
            // 14). F-079 (ADR-038): the lead invites the guardian's address
            // and the guardian accepts, both through the API.
            invite_guardian(seed, s).await?;
        }
        let milestone = Milestone {
            id: MilestoneId::from_raw(s.proposal.raw().saturating_add(6_000)),
            amount: PosAmount::new(eur(s.cents)?).map_err(|e| format!("{e:?}"))?,
            start: Timestamp::from_micros(DEADLINE.saturating_add(40 * DAY)),
            due: Timestamp::from_micros(DEADLINE.saturating_add(300 * DAY)),
            activity: None,
            deliverables: Vec::new(),
        };
        let content = narrative(s);
        // Daniel, 2026-11-16: the plan names its stored work plan text, so
        // the team reads it back on the proposal page (R-SB-01, ADR-007).
        let text = seed.private_text(s.proposal, &work_plan(s)).await?;
        seed.by(
            s.lead,
            Core::RecordPlanVersion {
                plan: plan_of(s.proposal),
                proposal: s.proposal,
                origin: PlanOrigin::Submitted,
                supersedes: None,
                tasks: vec![Task {
                    milestones: vec![milestone],
                }],
                content: text.digest(),
                text: Some(text),
            },
        )?;
        let id = s.proposal.raw().to_string();
        seed.api(
            s.lead,
            ApiMethod::Put,
            &format!("/proposals/{id}/workspace"),
            &obj(vec![
                ("narrative", content.into()),
                ("summary", s.summary.into()),
                ("title", s.title.into()),
            ]),
        )
        .await?;
    }
    Ok(())
}

/// F-079 (ADR-038): the two steps by which the guardian joins the draft of
/// `s`. The lead invites a synthetic address, which becomes the guardian's
/// login email, and the guardian reads its invitation and accepts it. The
/// demo's final guardian address is drawn again later, as before.
async fn invite_guardian(seed: &mut Seeder<'_>, s: &Seeded) -> Result<(), String> {
    let mail = email("guardian")?;
    seed.inner.ports.accounts.set_login_email(GUARDIAN, &mail);
    let id = s.proposal.raw().to_string();
    seed.api(
        s.lead,
        ApiMethod::Post,
        &format!("/proposals/{id}/guardian"),
        &obj(vec![("email", mail.as_str().into())]),
    )
    .await?;
    let mine = seed
        .api(
            GUARDIAN,
            ApiMethod::Get,
            "/me/team-invitations",
            &Value::Null,
        )
        .await?;
    let invitation = mine
        .get("invitations")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.get("proposal").and_then(Value::as_str) == Some(id.as_str()))
        })
        .and_then(|r| r.get("invitation"))
        .and_then(Value::as_str)
        .ok_or("F-079: the guardian sees no invitation")?
        .to_owned();
    seed.api(
        GUARDIAN,
        ApiMethod::Post,
        &format!("/me/team-invitations/{invitation}/accept"),
        &obj(vec![]),
    )
    .await?;
    Ok(())
}

/// The submission of `s` as its lead, then its assessment.
async fn submit_one(seed: &mut Seeder<'_>, s: &Seeded) -> Result<(), String> {
    {
        let id = s.proposal.raw().to_string();
        seed.api(
            s.lead,
            ApiMethod::Post,
            &format!("/proposals/{id}/submission"),
            &obj(vec![
                (
                    "ethics",
                    obj(vec![
                        ("issues_declared", false.into()),
                        ("text", "No ethics issue.".into()),
                    ]),
                ),
                ("notice", wire::int(1)),
                ("declaration", obj(vec![("wording", wire::int(1))])),
                ("plan", dec(plan_of(s.proposal).raw())),
            ]),
        )
        .await?;
        // M7 lane L-DEMO: the submission is assessed at once (I-10, I-11).
        let t = seed.tick();
        let n = narrative(s);
        let texts = [s.title, s.summary, n.as_str()];
        crate::assess::on_submit(seed.inner, t, CALL, s.proposal, texts).await?;
    }
    Ok(())
}

/// The coordinator's declaration, a passed knock-out, the reviewer
/// assignments of `reviewers`, the no-conflict declarations of
/// `declared` and the admission of `s` to stage 1. Admission needs at
/// least P-03 declared, conflict-free reviewers (R-EV-02).
fn admit_with(
    seed: &mut Seeder<'_>,
    s: &Seeded,
    reviewers: &[AccountId],
    declared: &[AccountId],
) -> Result<(), String> {
    seed.at(T_EVAL);
    seed.step(&declare(
        COORDINATOR,
        DeclarationSubject::Proposal(s.proposal),
        false,
        false,
    ))?;
    seed.step(&knock_out(s.proposal, true))?;
    for r in reviewers {
        let a = assignment_of(s.proposal, *r, AssignmentKind::Reviewer);
        seed.step(&assign(
            COORDINATOR,
            a,
            s.proposal,
            *r,
            AssignmentKind::Reviewer,
            Some(fresh_handle()?),
        ))?;
    }
    for r in declared {
        let a = assignment_of(s.proposal, *r, AssignmentKind::Reviewer);
        seed.step(&declare(
            *r,
            DeclarationSubject::Assignment(a),
            false,
            false,
        ))?;
    }
    seed.step(&admit(s.proposal))
}

/// Each reviewer of `reviewers` scores `s` with `values` through the API.
/// Those in `undeclared` first declare no conflict.
async fn score_all(
    seed: &mut Seeder<'_>,
    s: &Seeded,
    reviewers: &[AccountId],
    values: &[u8],
    undeclared: &[AccountId],
) -> Result<(), String> {
    for r in reviewers {
        let a = assignment_of(s.proposal, *r, AssignmentKind::Reviewer);
        if undeclared.contains(r) {
            seed.step(&declare(
                *r,
                DeclarationSubject::Assignment(a),
                false,
                false,
            ))?;
        }
        seed.api(
            *r,
            ApiMethod::Post,
            &format!("/assignments/{}/scores", a.raw()),
            &obj(vec![
                ("plan", dec(plan_of(s.proposal).raw())),
                ("stage", "One".into()),
                (
                    "values",
                    Value::Array(values.iter().map(|v| wire::int(i64::from(*v))).collect()),
                ),
            ]),
        )
        .await?;
    }
    Ok(())
}

/// Takes `s` from STAGE1 to RANKED: the close, a ranking summary by the
/// first reviewer, and "no questions" by every reviewer through the API.
async fn rank(seed: &mut Seeder<'_>, s: &Seeded, reviewers: &[AccountId]) -> Result<(), String> {
    seed.by(
        COORDINATOR,
        Core::CloseStage1 {
            proposal: s.proposal,
        },
    )?;
    let Some(first) = reviewers.first() else {
        return Err("no reviewer".to_owned());
    };
    let a = assignment_of(s.proposal, *first, AssignmentKind::Reviewer);
    seed.api(
        *first,
        ApiMethod::Post,
        &format!("/assignments/{}/ranking-summary", a.raw()),
        &obj(vec![
            ("neutral_summary", s.summary.into()),
            ("rationale", "Clear plan within the call scope.".into()),
            ("title", s.title.into()),
        ]),
    )
    .await?;
    for r in reviewers {
        let a = assignment_of(s.proposal, *r, AssignmentKind::Reviewer);
        seed.api(
            *r,
            ApiMethod::Post,
            &format!("/assignments/{}/no-questions", a.raw()),
            &Value::Null,
        )
        .await?;
    }
    Ok(())
}

/// The proposal of key `k`.
fn proposal(k: &str) -> Result<Seeded, String> {
    PROPOSALS
        .iter()
        .find(|s| s.key == k)
        .copied()
        .ok_or_else(|| format!("no proposal {k}"))
}

/// What a review seed holds per proposal: its assignments.
#[derive(Default)]
struct Held {
    reviewers: BTreeMap<&'static str, BTreeMap<&'static str, AssignmentId>>,
    irc: BTreeMap<&'static str, BTreeMap<&'static str, AssignmentId>>,
    future_call: bool,
    deliberation: Vec<&'static str>,
}

impl Held {
    fn note(&mut self, key: &'static str, reviewers: &[AccountId], kind: AssignmentKind) {
        let s = match proposal(key) {
            Ok(s) => s,
            Err(_) => return,
        };
        let map = match kind {
            AssignmentKind::Irc => &mut self.irc,
            _ => &mut self.reviewers,
        };
        let entry = map.entry(key).or_default();
        for r in reviewers {
            if let Some(p) = PERSONAS.iter().find(|p| p.account == *r) {
                entry.insert(p.key, assignment_of(s.proposal, *r, kind));
            }
        }
    }
}

/// Seeds `stage` (`e2e/review/contract.ts` `ReviewStage`).
async fn seed_review(
    seed: &mut Seeder<'_>,
    stage: ReviewAt,
) -> Result<(Vec<Seeded>, Held), String> {
    let mut held = Held::default();
    programme(seed, DEADLINE).await?;
    let x = proposal("x")?;
    let z = proposal("z")?;
    let w = proposal("w")?;
    let v = proposal("v")?;
    let u = proposal("u")?;
    let both = [R1, R2];
    match stage {
        ReviewAt::Submitted => {
            submit(seed, &[x, z, w, v]).await?;
        }
        ReviewAt::Stage1 | ReviewAt::Stage1Scored => {
            submit(seed, &[x, z, w, v]).await?;
            // R3 and R4 declare at admission, which needs P-03 declared
            // reviewers (R-EV-02), so R1 and R2 still have to declare.
            let four = [R1, R2, R3, R4];
            let early = [R3, R4];
            admit_with(seed, &x, &four, &early)?;
            admit_with(seed, &w, &four, &early)?;
            held.note("x", &four, AssignmentKind::Reviewer);
            held.note("w", &four, AssignmentKind::Reviewer);
            if stage == ReviewAt::Stage1Scored {
                score_all(seed, &x, &four, &[5, 5, 5], &both).await?;
                score_all(seed, &w, &four, &[3, 3, 3], &both).await?;
            }
        }
        ReviewAt::Stage2 => {
            submit(seed, &[x, z, w, v]).await?;
            admit_with(seed, &x, &both, &both)?;
            held.note("x", &both, AssignmentKind::Reviewer);
            score_all(seed, &x, &both, &[5, 5, 5], &[]).await?;
            seed.by(
                COORDINATOR,
                Core::CloseStage1 {
                    proposal: x.proposal,
                },
            )?;
        }
        ReviewAt::Ranked | ReviewAt::RankedTie => {
            let ranked: Vec<(Seeded, [u8; 3])> = if stage == ReviewAt::Ranked {
                vec![(x, [5, 5, 5]), (v, [5, 4, 5]), (w, [4, 4, 4])]
            } else {
                vec![(x, [4, 4, 4]), (w, [4, 4, 4])]
            };
            let all: Vec<Seeded> = ranked.iter().map(|(s, _)| *s).collect();
            submit(seed, &all).await?;
            for (s, values) in &ranked {
                let mut reviewers = vec![R1, R2];
                if s.key == "w" && stage == ReviewAt::Ranked {
                    reviewers.push(R4);
                }
                admit_with(seed, s, &reviewers, &both)?;
                held.note(s.key, &reviewers, AssignmentKind::Reviewer);
                if s.key == "w" && stage == ReviewAt::Ranked {
                    // R4 declares a conflict on w, so R4 is recused (Q16).
                    let a = assignment_of(s.proposal, R4, AssignmentKind::Reviewer);
                    seed.step(&declare(R4, DeclarationSubject::Assignment(a), true, false))?;
                }
                score_all(seed, s, &both, values, &[]).await?;
                rank(seed, s, &both).await?;
            }
        }
        ReviewAt::IrcReview => {
            let ranked = [(x, [5u8, 5, 5]), (v, [5, 4, 5]), (u, [4, 4, 5])];
            let all: Vec<Seeded> = ranked.iter().map(|(s, _)| *s).collect();
            submit(seed, &all).await?;
            for (s, values) in &ranked {
                admit_with(seed, s, &both, &both)?;
                held.note(s.key, &both, AssignmentKind::Reviewer);
                score_all(seed, s, &both, values, &[]).await?;
                rank(seed, s, &both).await?;
            }
            let round = DecisionId::from_raw(9_301);
            let rationale = seed.private_text(x.proposal, RATIONALE_CANARY).await?;
            let tie_break = seed.private_text(x.proposal, TIE_BREAK_CANARY).await?;
            held.deliberation = vec![RATIONALE_CANARY, TIE_BREAK_CANARY];
            seed.by(
                R1,
                Core::OpenCutOffRound {
                    round,
                    call: CALL,
                    order: ranked.iter().map(|(s, _)| s.proposal).collect(),
                    nominated: 3,
                    rationale,
                    tie_breaks: Some(tie_break),
                },
            )?;
            for m in [R1, R2, R3] {
                seed.by(
                    m,
                    Core::CastBallot {
                        round,
                        vote: Vote::For,
                    },
                )?;
            }
            seed.by(R1, Core::RecordCutOff { round })?;
            for (s, _) in &ranked {
                for i in [IRC, IRC2] {
                    let a = assignment_of(s.proposal, i, AssignmentKind::Irc);
                    seed.step(&assign(
                        COORDINATOR,
                        a,
                        s.proposal,
                        i,
                        AssignmentKind::Irc,
                        Some(fresh_handle()?),
                    ))?;
                }
                held.note(s.key, &[IRC, IRC2], AssignmentKind::Irc);
            }
            seed.by(STAFF_PM, publish(FUTURE_CALL))?;
            held.future_call = true;
            return Ok((all, held));
        }
    }
    let seeded = match stage {
        ReviewAt::Ranked => vec![x, v, w],
        ReviewAt::RankedTie => vec![x, w],
        _ => vec![x, z, w, v],
    };
    Ok((seeded, held))
}

/// The JSON of one seeded proposal.
fn proposal_json(inner: &Inner, s: &Seeded, held: &Held) -> Value {
    let state = fstp_domain::view::proposal_state(&inner.ports.engine.state().core, s.proposal)
        .map_or("UNKNOWN", |t| t.spec_name());
    let ids = |m: Option<&BTreeMap<&'static str, AssignmentId>>| {
        let mut o = Object::new();
        for (k, a) in m.into_iter().flatten() {
            let _ = o.insert(*k, dec(a.raw()));
        }
        Value::Object(o)
    };
    obj(vec![
        ("id", dec(s.proposal.raw())),
        ("state", state.into()),
        ("title", s.title.into()),
        ("neutral_summary", s.summary.into()),
        ("assignments", ids(held.reviewers.get(s.key))),
        ("irc_assignments", ids(held.irc.get(s.key))),
    ])
}

/// A fresh seed state: the cell state, each persona's key, enrolment link
/// and login email, and the identity canaries of the leads.
type FreshSeed = (Inner, Vec<Person>, Vec<String>);

/// A persona's key, its one-time enrolment link and its login email.
type Person = (&'static str, String, String);

/// A fresh state for a seed, over the review vault: a ledger that holds
/// the tenant's provisioning with A1 and A2 as its tenant admins, and
/// every persona and lead with a login email and a display handle. Each
/// scene then founds the organisation through real onboarding and
/// activation ([`found`], ADR-021).
fn fresh_review(info: &SiteInfo) -> Result<FreshSeed, String> {
    let mut store = MemStore::new();
    crate::onboarding::provision_two_admins(&mut store, ADMIN, ADMIN_2, T_SETUP)?;
    let world = World {
        store,
        truth: review_truth(),
        start: Timestamp::from_micros(T_SETUP),
        admins: [ADMIN, ADMIN_2].into_iter().collect(),
    };
    let mut auth = AuthState::new(info);
    let mut people = Vec::new();
    for p in &PERSONAS {
        let mail = email(p.key)?;
        auth.person(&mail, p.account);
        let url = auth.invite(p.account)?;
        people.push((p.key, url, mail));
    }
    let (pm_key, pm, _) = PROGRAMME_MANAGER;
    let mail = email(pm_key)?;
    auth.person(&mail, pm);
    let url = auth.invite(pm)?;
    people.push((pm_key, url, mail));
    let mut canaries = Vec::new();
    let mut leads = Vec::new();
    for s in &PROPOSALS {
        let mail = email(&format!("lead-{}", s.key))?;
        auth.person(&mail, s.lead);
        canaries.push(mail);
        leads.push(s.lead);
    }
    let inner = Inner::new(info, &world, auth, &primary_model())?;
    for p in &PERSONAS {
        inner.ports.accounts.name(p.account, p.label);
    }
    inner
        .ports
        .accounts
        .name(PROGRAMME_MANAGER.1, PROGRAMME_MANAGER.2);
    for (s, lead) in PROPOSALS.iter().zip(leads) {
        let name = format!("Synthetic applicant {} Lead-Person", s.key.to_uppercase());
        inner.ports.accounts.name(lead, &name);
        canaries.push(name);
    }
    Ok((inner, people, canaries))
}

/// The label of a review persona or of the programme manager, such as
/// `Committee member R1`.
pub(crate) fn persona_label(account: AccountId) -> Option<&'static str> {
    if let Some(l) = postgrant::label(account)
        .or_else(|| fastflow::label(account))
        .or_else(|| setup::label(account))
    {
        return Some(l);
    }
    if account == PROGRAMME_MANAGER.1 {
        return Some(PROGRAMME_MANAGER.2);
    }
    PERSONAS
        .iter()
        .find(|p| p.account == account)
        .map(|p| p.label)
}

/// A fresh cell seeded at review `stage`, for the demo page.
pub(crate) async fn demo_review(site: &Site, name: &str) -> Result<(), String> {
    let stage = ReviewAt::parse(name).ok_or_else(|| "stage".to_owned())?;
    let (inner, _) = build_review(&site.info, stage).await?;
    inner.set_scene(name);
    site.replace(inner);
    Ok(())
}

/// A fresh cell seeded at applicant state `at`, for the demo page.
pub(crate) async fn demo_applicant(site: &Site, name: &str) -> Result<(), String> {
    let at = At::parse(name).ok_or_else(|| "at".to_owned())?;
    let (inner, _) = build_applicant(&site.info, at).await?;
    inner.set_scene(name);
    site.replace(inner);
    Ok(())
}

/// `POST /test/scenario/review {stage}`.
pub(crate) async fn review(site: &Site, req: &Request) -> Response {
    let Some(body) = wire::body(req) else {
        return wire::bad("body");
    };
    let name = wire::str_member(&body, "stage")
        .unwrap_or_default()
        .to_owned();
    let Some(stage) = ReviewAt::parse(&name) else {
        return wire::bad("stage");
    };
    match build_review(&site.info, stage).await {
        Ok((inner, v)) => {
            inner.set_scene(&name);
            site.replace(inner);
            wire::json(StatusCode::OK, &v)
        }
        Err(e) => wire::refuse(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

pub(crate) async fn build_review(
    info: &SiteInfo,
    stage: ReviewAt,
) -> Result<(Inner, Value), String> {
    let (inner, people, canaries) = fresh_review(info)?;
    let mut seed = Seeder {
        inner: &inner,
        now: T_SETUP,
        command: 0,
        cookies: BTreeMap::new(),
    };
    let (seeded, held) = seed_review(&mut seed, stage).await?;
    inner
        .ports
        .clock
        .set(Timestamp::from_micros(T_NOW.max(seed.now)));
    let mut people_o = Object::new();
    for (key, url, _) in &people {
        let label = label_of_key(key);
        let _ = people_o.insert(
            *key,
            obj(vec![
                ("invite_url", url.as_str().into()),
                ("label", label.into()),
            ]),
        );
    }
    let mut proposals = Object::new();
    for s in &seeded {
        let _ = proposals.insert(s.key, proposal_json(&inner, s, &held));
    }
    let criteria: Vec<Value> = (1u128..=3)
        .map(|i| obj(vec![("id", dec(i)), ("max", wire::int(5))]))
        .collect();
    let strings = |v: &[String]| -> Value {
        Value::Array(v.iter().map(|s| Value::from(s.as_str())).collect::<Array>())
    };
    let deliberation: Vec<String> = held.deliberation.iter().map(|s| (*s).to_owned()).collect();
    let v = obj(vec![
        ("programme", dec(PROGRAMME.raw())),
        ("call", dec(CALL.raw())),
        ("future_call", held.future_call.into()),
        ("criteria", Value::Array(criteria.into_iter().collect())),
        (
            "knock_out",
            Value::Array((1u128..=3).map(dec).collect::<Array>()),
        ),
        ("people", Value::Object(people_o)),
        ("proposals", Value::Object(proposals)),
        ("identity_canaries", strings(&canaries)),
        ("deliberation_canaries", strings(&deliberation)),
        ("content_canary", CONTENT_CANARY.into()),
    ]);
    Ok((inner, v))
}

// ---------------------------------------------------------------------------
// The applicant seeds (`e2e/applicant/support.ts` `ScenarioAt`)
// ---------------------------------------------------------------------------

/// Where `POST /test/scenario/applicant {at}` leaves the seeded proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum At {
    OpenCall,
    /// M7 lane L-DEMO: the open call with z drafted from the corpus, for
    /// the pre-check (R-LA-06).
    Draft,
    /// Lane m4/proposal-read: x submitted and admitted, so its lead reads
    /// the submitted application in STAGE1. Seeded through the control
    /// route only: the demo page does not list it.
    Stage1,
    Stage2,
    IrcReviewMinor,
    Negotiation,
    NotSelected,
    DeferredAfterConcern,
    Ineligible,
}

impl At {
    pub(crate) fn parse(s: &str) -> Option<At> {
        Some(match s {
            "OPEN_CALL" => At::OpenCall,
            "DRAFT" => At::Draft,
            "STAGE1" => At::Stage1,
            "STAGE2" => At::Stage2,
            "IRC_REVIEW_MINOR" => At::IrcReviewMinor,
            "NEGOTIATION" => At::Negotiation,
            "NOT_SELECTED" => At::NotSelected,
            "DEFERRED_AFTER_CONCERN" => At::DeferredAfterConcern,
            "INELIGIBLE" => At::Ineligible,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            At::OpenCall => "OPEN_CALL",
            At::Draft => "DRAFT",
            At::Stage1 => "STAGE1",
            At::Stage2 => "STAGE2",
            At::IrcReviewMinor => "IRC_REVIEW_MINOR",
            At::Negotiation => "NEGOTIATION",
            At::NotSelected => "NOT_SELECTED",
            At::DeferredAfterConcern => "DEFERRED_AFTER_CONCERN",
            At::Ineligible => "INELIGIBLE",
        }
    }
}

/// The guardian of v's minor lead (state-machine NOTE 14).
const GUARDIAN: AccountId = AccountId::from_raw(401);

/// The deadline of the `OPEN_CALL` seed: 30 minutes after the cell
/// clock's start, so a spec can pass it within one session (P-72).
const OPEN_DEADLINE: i64 = T_NOW + 30 * 60 * SECOND;

/// `t` as an RFC 3339 instant in UTC, to the second.
fn rfc3339(t: i64) -> String {
    let secs = t.div_euclid(SECOND);
    let day = fstp_api_core_day(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{day}T{:02}:{:02}:{:02}Z",
        rem.div_euclid(3_600),
        rem.rem_euclid(3_600).div_euclid(60),
        rem.rem_euclid(60)
    )
}

/// The civil date of `days` since 1970-01-01, `YYYY-MM-DD`, on integers.
fn fstp_api_core_day(days: i64) -> String {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe.div_euclid(1_460))
        .saturating_add(doe.div_euclid(36_524))
        .saturating_sub(doe.div_euclid(146_096))
        .div_euclid(365);
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.div_euclid(4))
            .saturating_sub(yoe.div_euclid(100)),
    );
    let mp = doy.saturating_mul(5).saturating_add(2).div_euclid(153);
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).div_euclid(5))
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let y = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(i64::from(m <= 2));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Takes the proposals of `ranked` from submission to RANKED, each with
/// R1 and R2 and their scores, then opens, votes and records one cut-off
/// round that nominates all of them, and assigns I1 and I2 to each IRC
/// case. Returns the IRC assignments by proposal.
async fn to_irc(
    seed: &mut Seeder<'_>,
    ranked: &[(Seeded, [u8; 3])],
    held: &mut Held,
) -> Result<(), String> {
    let both = [R1, R2];
    for (s, values) in ranked {
        admit_with(seed, s, &both, &both)?;
        held.note(s.key, &both, AssignmentKind::Reviewer);
        score_all(seed, s, &both, values, &[]).await?;
        rank(seed, s, &both).await?;
    }
    let first = ranked
        .first()
        .map(|(s, _)| s.proposal)
        .ok_or("no proposal")?;
    let round = DecisionId::from_raw(9_301);
    let rationale = seed.private_text(first, RATIONALE_CANARY).await?;
    let tie_break = seed.private_text(first, TIE_BREAK_CANARY).await?;
    held.deliberation = vec![RATIONALE_CANARY, TIE_BREAK_CANARY];
    seed.by(
        R1,
        Core::OpenCutOffRound {
            round,
            call: CALL,
            order: ranked.iter().map(|(s, _)| s.proposal).collect(),
            nominated: u32::try_from(ranked.len()).map_err(|e| e.to_string())?,
            rationale,
            tie_breaks: Some(tie_break),
        },
    )?;
    for m in [R1, R2, R3] {
        seed.by(
            m,
            Core::CastBallot {
                round,
                vote: Vote::For,
            },
        )?;
    }
    seed.by(R1, Core::RecordCutOff { round })?;
    for (s, _) in ranked {
        for i in [IRC, IRC2] {
            let a = assignment_of(s.proposal, i, AssignmentKind::Irc);
            seed.step(&assign(
                COORDINATOR,
                a,
                s.proposal,
                i,
                AssignmentKind::Irc,
                Some(fresh_handle()?),
            ))?;
            seed.step(&declare(i, DeclarationSubject::Assignment(a), false, false))?;
        }
        held.note(s.key, &[IRC, IRC2], AssignmentKind::Irc);
    }
    Ok(())
}

/// Every IRC member of `s` records `verdict` through the API.
async fn irc_verdicts(seed: &mut Seeder<'_>, s: &Seeded, concern: bool) -> Result<(), String> {
    let members: &[AccountId] = if concern { &[IRC] } else { &[IRC, IRC2] };
    for i in members {
        let a = assignment_of(s.proposal, *i, AssignmentKind::Irc);
        let verdict = if concern {
            obj(vec![
                (
                    "concern",
                    "Synthetic concern: the plan is not frugal enough.".into(),
                ),
                ("type", "Concern".into()),
            ])
        } else {
            obj(vec![("type", "Validate".into())])
        };
        seed.api(
            *i,
            ApiMethod::Post,
            &format!("/irc-assignments/{}/review", a.raw()),
            &obj(vec![("verdict", verdict)]),
        )
        .await?;
    }
    Ok(())
}

/// Seeds `at` and returns the seeded proposal, if any, and its questions.
async fn seed_applicant(
    seed: &mut Seeder<'_>,
    at: At,
) -> Result<(Option<Seeded>, Vec<String>, Held), String> {
    let mut held = Held::default();
    let deadline = if matches!(at, At::OpenCall | At::Draft) {
        OPEN_DEADLINE
    } else {
        DEADLINE
    };
    programme(seed, deadline).await?;
    let x = proposal("x")?;
    let v = proposal("v")?;
    let both = [R1, R2];
    let mut handles = Vec::new();
    let seeded = match at {
        At::OpenCall => None,
        At::Draft => {
            let z = proposal("z")?;
            draft(seed, &[z]).await?;
            Some(z)
        }
        At::Ineligible => {
            submit(seed, &[x]).await?;
            seed.at(T_EVAL);
            seed.step(&declare(
                COORDINATOR,
                DeclarationSubject::Proposal(x.proposal),
                false,
                false,
            ))?;
            seed.step(&knock_out(x.proposal, false))?;
            Some(x)
        }
        At::Stage1 => {
            submit(seed, &[x]).await?;
            admit_with(seed, &x, &both, &both)?;
            Some(x)
        }
        At::NotSelected => {
            submit(seed, &[x]).await?;
            admit_with(seed, &x, &both, &both)?;
            score_all(seed, &x, &both, &[3, 3, 3], &[]).await?;
            seed.by(
                COORDINATOR,
                Core::CloseStage1 {
                    proposal: x.proposal,
                },
            )?;
            Some(x)
        }
        At::Stage2 => {
            submit(seed, &[x]).await?;
            admit_with(seed, &x, &both, &both)?;
            score_all(seed, &x, &both, &[5, 5, 5], &[]).await?;
            seed.by(
                COORDINATOR,
                Core::CloseStage1 {
                    proposal: x.proposal,
                },
            )?;
            for (r, q) in [
                (R1, "Synthetic question: which sensors are in the kit?"),
                (R2, "Synthetic question: who maintains the firmware?"),
            ] {
                let a = assignment_of(x.proposal, r, AssignmentKind::Reviewer);
                seed.api(
                    r,
                    ApiMethod::Post,
                    &format!("/assignments/{}/questions", a.raw()),
                    &obj(vec![("text", q.into())]),
                )
                .await?;
                let state = seed.inner.ports.engine.state();
                if let Some(h) = state.core.review().get(a).and_then(|x| x.handle) {
                    let b = h.bytes();
                    let head: Vec<u8> = b.iter().take(4).copied().collect();
                    handles.push(format!("R-{}", wire::hex(&head)));
                }
            }
            Some(x)
        }
        At::Negotiation => {
            submit(seed, &[x]).await?;
            to_irc(seed, &[(x, [5, 5, 5])], &mut held).await?;
            irc_verdicts(seed, &x, false).await?;
            Some(x)
        }
        At::DeferredAfterConcern => {
            submit(seed, &[x]).await?;
            to_irc(seed, &[(x, [5, 5, 5])], &mut held).await?;
            seed.by(STAFF_PM, publish(FUTURE_CALL))?;
            irc_verdicts(seed, &x, true).await?;
            Some(x)
        }
        At::IrcReviewMinor => {
            seed.at(T_DRAFT);
            submit(seed, &[v]).await?;
            to_irc(seed, &[(v, [5, 4, 5])], &mut held).await?;
            irc_verdicts(seed, &v, false).await?;
            Some(v)
        }
    };
    Ok((seeded, handles, held))
}

/// `POST /test/scenario/applicant {at}`.
pub(crate) async fn applicant(site: &Site, req: &Request) -> Response {
    let Some(body) = wire::body(req) else {
        return wire::bad("body");
    };
    let name = wire::str_member(&body, "at").unwrap_or_default().to_owned();
    let Some(at) = At::parse(&name) else {
        return wire::bad("at");
    };
    match build_applicant(&site.info, at).await {
        Ok((inner, v)) => {
            inner.set_scene(&name);
            site.replace(inner);
            wire::json(StatusCode::OK, &v)
        }
        Err(e) => wire::refuse(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

pub(crate) async fn build_applicant(info: &SiteInfo, at: At) -> Result<(Inner, Value), String> {
    let (inner, people, _canaries) = fresh_review(info)?;
    let mut seed = Seeder {
        inner: &inner,
        now: T_SETUP,
        command: 0,
        cookies: BTreeMap::new(),
    };
    let (seeded, handles, _held) = seed_applicant(&mut seed, at).await?;
    inner
        .ports
        .clock
        .set(Timestamp::from_micros(T_NOW.max(seed.now)));
    let deadline = if matches!(at, At::OpenCall | At::Draft) {
        OPEN_DEADLINE
    } else {
        DEADLINE
    };
    let until = deadline
        .saturating_sub(inner.ports.clock.read().micros())
        .max(1);
    let call = obj(vec![
        ("id", dec(CALL.raw())),
        ("title", CALL_TITLE.into()),
        ("deadline", rfc3339(deadline).into()),
        ("time_zone", "Europe/Brussels".into()),
        (
            "amounts",
            Value::Array(
                ["400000.00", "5000.00", "100000.00"]
                    .iter()
                    .map(|a| Value::from(*a))
                    .collect::<Array>(),
            ),
        ),
        ("until_deadline_micros", wire::int(until)),
    ]);
    let mut auth = lock_auth(&inner);
    let person = |auth: &mut AuthState, account: AccountId, tag: &str| -> Result<Value, String> {
        let mail = email(tag)?;
        auth.person(&mail, account);
        let url = auth.invite(account)?;
        Ok(obj(vec![("email", mail.into()), ("enrol_url", url.into())]))
    };
    let (proposal_v, title_v, lead_v) = match &seeded {
        Some(s) => (
            dec(s.proposal.raw()),
            Value::from(s.title),
            person(&mut auth, s.lead, &format!("lead-{}-self", s.key))?,
        ),
        None => (Value::Null, Value::Null, Value::Null),
    };
    let guardian_v = if at == At::IrcReviewMinor {
        person(&mut auth, GUARDIAN, "guardian")?
    } else {
        Value::Null
    };
    let stage2_v = if at == At::Stage2 {
        let mut hidden = Vec::new();
        for p in PERSONAS.iter().filter(|p| matches!(p.key, "r1" | "r2")) {
            hidden.push(Value::from(p.label));
            hidden.push(dec(p.account.raw()));
            if let Some((_, _, mail)) = people.iter().find(|(k, _, _)| *k == p.key) {
                hidden.push(Value::from(mail.as_str()));
            }
        }
        obj(vec![
            (
                "handles",
                Value::Array(
                    handles
                        .iter()
                        .map(|h| Value::from(h.as_str()))
                        .collect::<Array>(),
                ),
            ),
            (
                "hidden",
                Value::Array(hidden.into_iter().collect::<Array>()),
            ),
        ])
    } else {
        Value::Null
    };
    drop(auth);
    let v = obj(vec![
        ("at", at.name().into()),
        ("call", call),
        ("proposal", proposal_v),
        ("title", title_v),
        ("lead", lead_v),
        ("guardian", guardian_v),
        ("stage2", stage2_v),
    ]);
    Ok((inner, v))
}

/// The M3 records of `inner`, locked.
fn lock_auth(inner: &Inner) -> std::sync::MutexGuard<'_, AuthState> {
    inner
        .auth
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use fstp_rt::future::block_on;

    fn info() -> SiteInfo {
        SiteInfo {
            name: "a",
            host: "a.fstp.localhost".to_owned(),
            origin: "http://a.fstp.localhost:8640".to_owned(),
            control: "http://127.0.0.1:8641".to_owned(),
            assets: fstp_web_assets::AssetSet::from_files("main.js", &[("main.js", b"export {};")])
                .unwrap(),
            auth_assets: std::sync::Arc::new(crate::assets::AuthAssets::empty()),
            demo_signin: false,
            tokens: fstp_api_testkit::fake::FakeTokens::default(),
        }
    }

    fn state_of(v: &Value, key: &str) -> String {
        v.get("proposals")
            .and_then(|p| p.get(key))
            .and_then(|p| p.get("state"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no state of {key} in {}", v.to_compact()))
            .to_owned()
    }

    /// L-08, I-69 (ADR-036; Daniel, 2026-11-22): the demo's SuperSAFE
    /// programme shows the approved funding acknowledgement with its
    /// grant agreement number, its acronym and the demo tenant's
    /// coordinator defaults, on the card that pages, PDFs and emails read.
    #[test]
    fn i69_l08_demo_card_shows_the_acknowledgement() {
        for inner in [
            block_on(build_review(&info(), ReviewAt::IrcReview))
                .unwrap()
                .0,
            block_on(build_applicant(&info(), At::Negotiation))
                .unwrap()
                .0,
        ] {
            let state = inner.ports.engine.state();
            let card = fstp_api_core::port::funding_card(&state, PROGRAMME).unwrap();
            assert_eq!(card.name, "SuperSAFE");
            assert_eq!(card.grant_number.as_deref(), Some("101342989"));
            assert_eq!(card.coordinator_name.as_deref(), Some("CrabNebula Ltd."));
            assert_eq!(
                card.coordinator_contact.as_deref(),
                Some("privacy@crabnebula.dev")
            );
            assert_eq!(
                card.acknowledgement.as_deref(),
                Some(
                    "SuperSAFE is funded by the European Union under the Horizon Europe grant agreement 101342989, SuperSAFE."
                )
            );
            assert_eq!(
                card.text_lines().last().map(String::as_str),
                card.acknowledgement.as_deref()
            );
        }
    }

    /// ADR-036 section 9, L-08, I-69 (Daniel, 2026-11-23): the demo seeds
    /// ELFA beside SuperSAFE as a second active programme of the same
    /// tenant, with its own funding card and a published call. The cards
    /// of both show the acknowledgement, and no demo persona gains an
    /// ELFA role, so each still reaches the same work from sign-in.
    #[test]
    fn adr036_q6_demo_seeds_elfa_beside_supersafe() {
        use fstp_domain::programme::{ProgrammeStatus, programme_status};
        for inner in [
            block_on(build_review(&info(), ReviewAt::Submitted))
                .unwrap()
                .0,
            block_on(build_applicant(&info(), At::OpenCall)).unwrap().0,
        ] {
            let state = inner.ports.engine.state();
            for p in [PROGRAMME, ELFA] {
                assert_eq!(
                    programme_status(&state.core, p),
                    Some(ProgrammeStatus::Active),
                    "{p:?}"
                );
            }
            let card = fstp_api_core::port::funding_card(&state, ELFA).unwrap();
            assert_eq!(card.name, "ELFA");
            assert_eq!(card.grant_number.as_deref(), Some("101298715"));
            assert_eq!(card.coordinator_name.as_deref(), Some("CrabNebula Ltd."));
            assert_eq!(
                card.coordinator_contact.as_deref(),
                Some("privacy@crabnebula.dev")
            );
            assert_eq!(
                card.acknowledgement.as_deref(),
                Some(
                    "ELFA is funded by the European Union under the Horizon Europe grant agreement 101298715, ELFA."
                )
            );
            let call = fstp_domain::programme::call(&state.core, ELFA_CALL).unwrap();
            assert_eq!(call.programme(), ELFA);
            assert!(
                fstp_domain::policy::frozen_policy(&state.core, ELFA_CALL).is_some(),
                "the ELFA call is published"
            );
            let roster = state.core.roster();
            for p in PERSONAS.iter().map(|p| p.account).chain([STAFF_PM]) {
                assert!(
                    !roster
                        .bindings()
                        .any(|(_, b)| b.account == p && b.programme == ELFA),
                    "{p:?} holds no ELFA role"
                );
            }
        }
    }

    /// R-EV-02, R-EV-08, R-IR-01 and NOTE 7 (design sections 2.2 J5 to J8):
    /// every review seed builds from genesis through production commands
    /// and leaves its proposals in the states the review specs read.
    #[test]
    fn r_ev_02_review_seeds_reach_their_states() {
        let want: [(ReviewAt, &[(&str, &str)]); 7] = [
            (
                ReviewAt::Submitted,
                &[("x", "SUBMITTED"), ("z", "SUBMITTED")],
            ),
            (ReviewAt::Stage1, &[("x", "STAGE1"), ("w", "STAGE1")]),
            (ReviewAt::Stage1Scored, &[("x", "STAGE1"), ("w", "STAGE1")]),
            (ReviewAt::Stage2, &[("x", "STAGE2")]),
            (
                ReviewAt::Ranked,
                &[("x", "RANKED"), ("v", "RANKED"), ("w", "RANKED")],
            ),
            (ReviewAt::RankedTie, &[("x", "RANKED"), ("w", "RANKED")]),
            (
                ReviewAt::IrcReview,
                &[
                    ("x", "IRC_REVIEW"),
                    ("v", "IRC_REVIEW"),
                    ("u", "IRC_REVIEW"),
                ],
            ),
        ];
        for (stage, states) in want {
            let (_, v) =
                block_on(build_review(&info(), stage)).unwrap_or_else(|e| panic!("{stage:?}: {e}"));
            for (key, tag) in states {
                assert_eq!(state_of(&v, key), *tag, "{stage:?}: {key}");
            }
        }
    }

    /// R-EV-02 (design sections 2.2 J1 and J6, 15.0 of 2026-10-31): every
    /// review seed invites the programme manager M1 under its label, and
    /// the demo page's line for each person says what they can do in the
    /// scene. In stage1, R1 has two review assignments to declare first.
    #[test]
    fn r_ev_02_review_seed_lists_m1_and_says_what_each_person_can_do() {
        let (inner, v) = block_on(build_review(&info(), ReviewAt::Stage1)).unwrap();
        let m1 = v.get("people").and_then(|p| p.get("m1")).unwrap();
        assert_eq!(
            m1.get("label").and_then(Value::as_str),
            Some("Programme manager M1")
        );
        let invited: Vec<AccountId> = lock_auth(&inner)
            .open_invites()
            .into_iter()
            .map(|(a, _)| a)
            .collect();
        assert!(invited.contains(&STAFF_PM), "M1 has a sign-in link");
        assert_eq!(persona_label(STAFF_PM), Some("Programme manager M1"));
        // Under strict D2e the seeded programme is activated through the
        // creator, so it holds a draft and both creator pages read it.
        let pm = crate::demo::what_they_can_do(&inner, STAFF_PM);
        assert_eq!(
            pm,
            "Programme manager: the programme editor and people pages of the programme, and its call boards."
        );
        let r1 = crate::demo::what_they_can_do(&inner, R1);
        assert!(
            r1.contains("2 review assignments to work on, 2 to declare first"),
            "{r1}"
        );
        let i1 = crate::demo::what_they_can_do(&inner, IRC);
        assert_eq!(i1, "IRC member: no IRC case in this scene.");
    }

    /// R-EV-02, R-IR-02 (design section 15.0 of 2026-10-31; review
    /// findings U1 to U4): the demo line of each person promises only
    /// pages that open. Finished review assignments and decided IRC
    /// cases are counted as finished, the chair line names no cut-off
    /// round, and the programme manager is sent to the creator pages only
    /// when the programme holds a draft. Under strict D2e every seeded
    /// programme holds one.
    #[test]
    fn r_ev_02_demo_lines_promise_only_pages_that_open() {
        let (ranked, _) = block_on(build_review(&info(), ReviewAt::Ranked)).unwrap();
        let r1 = crate::demo::what_they_can_do(&ranked, R1);
        assert!(
            r1.starts_with("Committee member: no review assignment open in this scene ("),
            "{r1}"
        );
        assert!(!r1.contains("to work on"), "{r1}");
        let h1 = crate::demo::what_they_can_do(&ranked, CHAIR);
        assert!(!h1.contains("cut-off"), "{h1}");
        let pm = crate::demo::what_they_can_do(&ranked, STAFF_PM);
        assert!(
            ranked
                .ports
                .engine
                .state()
                .creator
                .draft(PROGRAMME)
                .is_some()
                && pm.contains("programme editor"),
            "{pm}"
        );
        let (irc, _) = block_on(build_review(&info(), ReviewAt::IrcReview)).unwrap();
        let i1 = crate::demo::what_they_can_do(&irc, IRC);
        assert!(i1.contains(" to work on, "), "{i1}");
        let (neg, _) = block_on(build_applicant(&info(), At::Negotiation)).unwrap();
        let i1 = crate::demo::what_they_can_do(&neg, IRC);
        assert!(
            i1.starts_with("IRC member: no IRC case open in this scene ("),
            "{i1}"
        );
        let r1 = crate::demo::what_they_can_do(&neg, R1);
        assert!(!r1.contains("to work on"), "{r1}");
    }

    /// R-SB-02, R-EV-04, R-IR-02, R-NG-06 and I-18 (design section 2.2 J4):
    /// every applicant seed builds from genesis through production
    /// commands, and the seeded proposal is in the state its name says.
    #[test]
    fn r_sb_02_applicant_seeds_reach_their_states() {
        let want = [
            (At::Stage1, "STAGE1"),
            (At::Stage2, "STAGE2"),
            (At::IrcReviewMinor, "IRC_REVIEW"),
            (At::Negotiation, "NEGOTIATION"),
            (At::NotSelected, "NOT_SELECTED"),
            (At::DeferredAfterConcern, "DEFERRED"),
            (At::Ineligible, "INELIGIBLE"),
        ];
        for (at, tag) in want {
            let (inner, v) =
                block_on(build_applicant(&info(), at)).unwrap_or_else(|e| panic!("{at:?}: {e}"));
            let p = v
                .get("proposal")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u128>().ok())
                .unwrap_or_else(|| panic!("{at:?}: no proposal"));
            let state = fstp_domain::view::proposal_state(
                &inner.ports.engine.state().core,
                ProposalId::from_raw(p),
            );
            assert_eq!(state.map(|t| t.spec_name()), Some(tag), "{at:?}");
        }
        let (_, open) = block_on(build_applicant(&info(), At::OpenCall)).unwrap();
        assert!(open.get("proposal").is_some_and(Value::is_null));
    }

    /// The seeded proposal of an applicant scene.
    fn seeded_proposal(v: &Value) -> ProposalId {
        let p = v
            .get("proposal")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or_else(|| panic!("no proposal in {}", v.to_compact()));
        ProposalId::from_raw(p)
    }

    /// The lead of the seeded proposal `p`.
    fn lead_of(inner: &Inner, p: ProposalId) -> AccountId {
        inner
            .ports
            .engine
            .state()
            .core
            .roster()
            .bindings()
            .map(|(_, b)| *b)
            .find(|b| b.role == Role::Applicant && b.proposal() == Some(p))
            .map(|b| b.account)
            .unwrap_or_else(|| panic!("no lead of {p:?}"))
    }

    /// A seeding run over `inner`, resumed at the cell clock.
    fn seeder(inner: &Inner) -> Seeder<'_> {
        Seeder {
            inner,
            now: inner.ports.clock.read().micros(),
            command: 1_000,
            cookies: BTreeMap::new(),
        }
    }

    /// R-EV-01, NOTE 3, NOTE 6 (issue #100): the call board through the
    /// API gives each submitted proposal its recorded stage 1 outcome.
    /// Only a recorded pass reads true: z is withdrawn before its close,
    /// x after its pass, w is not selected at stage 1, u is not selected
    /// below the cut-off, and v goes on to IRC_REVIEW.
    #[test]
    fn r_ev_01_note_3_board_reads_every_recorded_outcome() {
        use fstp_domain_testkit::r#gen::review::withdraw;
        use fstp_domain_testkit::mc::life_model::{ballots, cut_off, cut_off_decision};
        let (inner, _, _) = fresh_review(&info()).unwrap();
        let mut seed = seeder(&inner);
        let [x, z, w, v, u] = PROPOSALS;
        let both = [R1, R2];
        block_on(async {
            programme(&mut seed, DEADLINE).await?;
            submit(&mut seed, &PROPOSALS).await?;
            seed.step(&withdraw(z.lead, z.proposal))?;
            for (s, values) in [(x, [5, 5, 5]), (w, [1, 1, 1])] {
                admit_with(&mut seed, &s, &both, &both)?;
                score_all(&mut seed, &s, &both, &values, &[]).await?;
                seed.by(
                    COORDINATOR,
                    Core::CloseStage1 {
                        proposal: s.proposal,
                    },
                )?;
            }
            seed.step(&withdraw(x.lead, x.proposal))?;
            for (s, values) in [(v, [5, 5, 5]), (u, [4, 4, 5])] {
                admit_with(&mut seed, &s, &both, &both)?;
                score_all(&mut seed, &s, &both, &values, &[]).await?;
                rank(&mut seed, &s, &both).await?;
            }
            for step in cut_off(
                R1,
                cut_off_decision(1),
                CALL,
                vec![v.proposal, u.proposal],
                1,
                false,
                ballots(&[R1, R2, R3], Vote::For),
            ) {
                seed.step(&step)?;
            }
            Ok::<(), String>(())
        })
        .unwrap_or_else(|e| panic!("the seed: {e}"));
        let board = block_on(seed.api(
            COORDINATOR,
            ApiMethod::Get,
            &format!("/calls/{}/board", CALL.raw()),
            &Value::Null,
        ))
        .unwrap_or_else(|e| panic!("the board read: {e}"));
        let row = |s: Seeded, state: &str, passed: bool| {
            obj(vec![
                ("proposal", dec(s.proposal.raw())),
                ("state", state.into()),
                ("title", s.title.into()),
                ("stage1_passed", passed.into()),
            ])
        };
        let want = [
            row(x, "WITHDRAWN", true),
            row(z, "WITHDRAWN", false),
            row(w, "NOT_SELECTED", false),
            row(v, "IRC_REVIEW", true),
            row(u, "NOT_SELECTED", true),
        ];
        assert_eq!(
            board.to_compact(),
            Value::Array(want.into_iter().collect::<Array>()).to_compact()
        );
    }

    /// R-SB-01, ADR-007 (Daniel, 2026-11-16: the plan text reads back in
    /// seeded scenes): the STAGE1 seed records its plan through the
    /// ledger with its stored work plan text named, so the lead's plan
    /// read gives that text.
    #[test]
    fn r_sb_01_seeded_plan_reads_with_its_text() {
        let (inner, v) = block_on(build_applicant(&info(), At::Stage1)).unwrap();
        let p = seeded_proposal(&v);
        let lead = lead_of(&inner, p);
        let s = PROPOSALS
            .iter()
            .find(|s| s.proposal == p)
            .unwrap_or_else(|| panic!("no seed of {p:?}"));
        let mut seed = seeder(&inner);
        let reply = block_on(seed.api(
            lead,
            ApiMethod::Get,
            &format!("/proposals/{}/plan", p.raw()),
            &Value::Null,
        ))
        .unwrap_or_else(|e| panic!("the plan read: {e}"));
        let plan = reply
            .get("plan")
            .unwrap_or_else(|| panic!("no plan: {}", reply.to_compact()));
        assert_eq!(
            plan.get("text").and_then(Value::as_str),
            Some(work_plan(s).as_str()),
            "{}",
            reply.to_compact()
        );
        assert!(plan.get("text_erased").is_none());
    }

    /// R-EV-05, NOTE 1 (design section 2.2 J4): in stage 2 the lead
    /// submits a revised plan through one call. The page form records the
    /// plan version of origin "stage 2 revision" and submits it as the
    /// revision in one ledger entry: both records carry the same command
    /// id, and nothing else is in that entry. The reply names the plan and
    /// its total, and the proposal stays in STAGE2.
    #[test]
    fn r_ev_05_stage2_revision_is_one_entry() {
        use fstp_api_core::port::AsyncEngine;
        use fstp_domain::record::Record as CoreRecord;
        let (inner, v) = block_on(build_applicant(&info(), At::Stage2)).unwrap();
        let p = seeded_proposal(&v);
        let lead = lead_of(&inner, p);
        let milestone = obj(vec![
            ("amount", "1800.00".into()),
            ("start", "2027-03-01".into()),
            ("due", "2027-06-30".into()),
        ]);
        let task = obj(vec![(
            "milestones",
            Value::Array(vec![milestone].into_iter().collect::<Array>()),
        )]);
        let form = obj(vec![
            ("description", "A synthetic revised work plan.".into()),
            (
                "tasks",
                Value::Array(vec![task].into_iter().collect::<Array>()),
            ),
        ]);
        let mut seed = seeder(&inner);
        let reply = block_on(seed.api(
            lead,
            ApiMethod::Post,
            &format!("/proposals/{}/stage2/revision", p.raw()),
            &form,
        ))
        .unwrap_or_else(|e| panic!("the revision: {e}"));
        assert_eq!(
            reply.get("total").and_then(Value::as_str),
            Some("1800.00"),
            "{}",
            reply.to_compact()
        );
        let plan = reply
            .get("plan")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u128>().ok())
            .map(PlanVersionId::from_raw)
            .unwrap_or_else(|| panic!("no plan in {}", reply.to_compact()));
        let ledger = inner.ports.engine.ledger().unwrap();
        let core = |r: &fstp_engine::Record| match r {
            fstp_engine::Record::Core(c) => Some(c.clone()),
            _ => None,
        };
        let submitted = ledger
            .iter()
            .find(|e| {
                matches!(core(&e.record), Some(CoreRecord::RevisionSubmitted { plan: x, proposal })
                    if x == plan && proposal == p)
            })
            .unwrap_or_else(|| panic!("no RevisionSubmitted of {plan:?}"));
        let entry: Vec<_> = ledger
            .iter()
            .filter(|e| e.command == submitted.command)
            .collect();
        assert_eq!(entry.len(), 2, "one entry of two records: {entry:?}");
        assert!(
            matches!(core(&entry[0].record), Some(CoreRecord::PlanVersionRecorded(r))
                if r.plan == plan && r.proposal == p && r.origin == PlanOrigin::Stage2Revision),
            "the plan comes first: {entry:?}"
        );
        assert_eq!(entry[1].seq, submitted.seq);
        let state = fstp_domain::view::proposal_state(&inner.ports.engine.state().core, p);
        assert_eq!(state.map(|t| t.spec_name()), Some("STAGE2"));
    }

    /// I-18, R-NG-01 NOTE and state-machine NOTE 14: the guardian of a
    /// minor-flagged proposal in IRC_REVIEW starts the consent on the
    /// vault origin. The reply is the vault's write page on
    /// `id.<cell host>`, with a ticket in the fragment and no query. The
    /// vault starts a guardian consent verification of that proposal. The
    /// lead cannot start it, and the proposal waits in IRC_REVIEW.
    #[test]
    fn i18_guardian_consent_runs_on_the_vault_origin_and_the_proposal_waits() {
        use fstp_api_core::port::VerificationPurpose;
        let (inner, v) = block_on(build_applicant(&info(), At::IrcReviewMinor)).unwrap();
        let p = seeded_proposal(&v);
        let lead = lead_of(&inner, p);
        let mut seed = seeder(&inner);
        let path = format!("/proposals/{}/guardian/consent", p.raw());
        let refused = block_on(seed.api(lead, ApiMethod::Post, &path, &obj(vec![])));
        assert!(refused.is_err(), "the lead starts no consent: {refused:?}");
        let reply = block_on(seed.api(GUARDIAN, ApiMethod::Post, &path, &obj(vec![])))
            .unwrap_or_else(|e| panic!("the guardian: {e}"));
        let to = reply
            .get("redirect")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no redirect in {}", reply.to_compact()));
        let ticket = to
            .strip_prefix("http://id.a.fstp.localhost:8640/w#")
            .unwrap_or_else(|| panic!("not the vault write page: {to}"));
        assert!(
            !ticket.is_empty() && !ticket.contains(['?', '#', '/']),
            "{to}"
        );
        assert_eq!(
            inner.ports.vault.verifications(),
            vec![(VerificationPurpose::GuardianConsent(p), GUARDIAN)]
        );
        let state = fstp_domain::view::proposal_state(&inner.ports.engine.state().core, p);
        assert_eq!(state.map(|t| t.spec_name()), Some("IRC_REVIEW"));
    }
}
