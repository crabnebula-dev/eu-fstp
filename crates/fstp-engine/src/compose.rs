//! The engine compositions of the creator, activation and publication
//! (I-51, I-52, I-66, I-67, M4 design sections 3.2 and 3.4, change D2e).
//!
//! # The creator path
//!
//! `Command::Creator` carries one `fstp_creator::CreatorCommand`, the
//! command a person issued and a step-up names. The facts the shell
//! supplies beside it come from a [`CreatorEnvironment`].
//! [`creator_queries`] lists the vault questions of the command, and
//! [`decide_creator_command`] decides it in one entry:
//!
//! 1. The environment gives the shell's [`CreatorInputs`]: the probes it
//!    ran in the same request, the SoD previews, the Q35 vault answers,
//!    the attested tenant admin set, the ports present, the theme and the
//!    profile. The engine then replaces the inputs it owns: the count of
//!    unresolved import proposals, read from the import store (Q30), and
//!    the `IsVerified` and `SameIdentityAsAny` answers, read from the vault
//!    answers the driver obtained. The environment's values for these are
//!    never read.
//! 2. `fstp_creator::decide_creator` returns the creator records and the
//!    core commands of the same entry.
//! 3. Each core command is decided by `fstp_domain::decide` with the same
//!    actor and context, on the core state after the earlier ones.
//! 4. An `ActivationApproved` record composes the core `ActivateProgramme`
//!    through [`activate_command`], the only place that builds it (D2e).
//!    The entry then holds the probe results, the approval, the vault
//!    outcomes of the approval, and the core activation records.
//! 5. An `ActivationOverridden` record (ADR-022, Daniel 2026-11-15)
//!    composes the core `ActivateProgramme` with its reason through
//!    [`override_command`]. The core guard admits a builder only for such
//!    a command from a tenant admin of the builder set. The override asks
//!    no `SameIdentityAsAny` question.
//!
//! The engine fold refuses an entry with a `ProgrammeActivated` of
//! any programme without its `ActivationApproved`, and the reverse
//! (crate root, `apply_in`).
//!
//! # Readings, interim, pending Daniel
//!
//! - The SoD previews are the shell's input. The shell runs
//!   `fstp_domain::roles::preview_grant` over
//!   `fstp_creator::preview_targets` and records every vault answer in
//!   the audit log (`overview.md` NOTE 5, lane W3b). A preview is
//!   advisory: the grant checks the SoD guards again (enforcement point
//!   1). A missing outcome fails closed as `InviteeRefused`.
//! - The creator's vault questions are asked for the commands that read
//!   the validation report: acknowledging a warning, requesting
//!   activation and approving it. The `IsVerified` answers of an approval
//!   are recorded as core `VaultOutcome` records in its entry.
//! - The core `ActivateProgramme` names the creator's report through
//!   [`report_ref`]: the programme, the revision and the row count, as
//!   bytes. The crates on this path compute no hash, so it is a
//!   reference, not a digest. The fold pairs it with the approval of the
//!   same entry.
//! - The core questions of the composed commands are asked with the
//!   creator questions. They are predicted from the creator decision
//!   without vault answers, which the composing commands never read
//!   (opening a draft and saving fields), and for an approval from the
//!   approver and the draft's builders. A composed command whose questions
//!   were not asked is refused with `FactsIncomplete`, so a wrong
//!   prediction fails closed.
//! - [`NoEnvironment`] is the environment of `DomainDecider`. It supplies
//!   no shell fact, so every creator command that needs one fails closed.
//!   A shell passes its own through `CreatorDecider`.
//!
//! # Publication
//!
//! A core `PublishCall` decided with the shell's [`GuideFacts`] carries
//! its `GuidePublished` in the same entry ([`with_guide`], R-GA-01, I-52).
//! The engine binds and renders the Guide over the state with the
//! publication folded, and refuses the publication with I-52 when the
//! Guide lacks a required section or a placeholder does not resolve. The
//! entry stores the canonical document, its SHA-256 digest and the page
//! (I-53). [`publication`] still fails closed, since a call's
//! publication arrives as a core command.

use std::collections::{BTreeMap, BTreeSet};

use fstp_creator::{
    ActivationApproved, ActivationOverridden, CreatorCommand, CreatorDecision, CreatorInputs,
    CreatorRecord, CreatorRefusal, DraftRevision, PortPresence, ProbeSet, SodPreview, Theme,
    VaultChecks, vault_questions,
};
use fstp_domain::command::{Actor, Ctx};
use fstp_domain::id::{AccountId, CallId, ProgrammeId};
use fstp_domain::oracle::{Answers, Query};
use fstp_domain::policy::activation::ReportDigest;
use fstp_domain::programme::CallStatus;
use fstp_domain::refusal::{Refusal, RefusalDetail, RefusalReason, RuleRef};
use fstp_domain::state::State;
use fstp_domain::{Record as CoreRecord, Via};
use fstp_ledger::Seq;
use fstp_programme::OpenPeriodRefusal;

use crate::{Command, EngineState, Record};

/// The facts the shell supplies for one creator decision, beyond the
/// command (design 3.2, `CreatorInputs`).
pub trait CreatorEnvironment {
    /// The shell's inputs for `cmd` in `state`. The engine replaces the
    /// parts it owns (module documentation).
    fn creator_inputs(&self, state: &EngineState, cmd: &CreatorCommand, ctx: &Ctx)
    -> CreatorInputs;

    /// The facts of the Guide of `call` at its publication in `state`
    /// ([`GuideFacts`]), or `None` when the shell supplies none. The
    /// default supplies none, so the publication is refused with I-52
    /// ([`with_guide`]).
    fn guide_facts(&self, state: &EngineState, call: CallId) -> Option<GuideFacts> {
        let _ = (state, call);
        None
    }
}

impl<E: CreatorEnvironment + ?Sized> CreatorEnvironment for &E {
    fn creator_inputs(
        &self,
        state: &EngineState,
        cmd: &CreatorCommand,
        ctx: &Ctx,
    ) -> CreatorInputs {
        (**self).creator_inputs(state, cmd, ctx)
    }

    fn guide_facts(&self, state: &EngineState, call: CallId) -> Option<GuideFacts> {
        (**self).guide_facts(state, call)
    }
}

/// No shell facts: every probe absent, no SoD preview, no Q35 answer, no
/// attested tenant admin, no port, the M4 default theme and no profile.
/// Every check that needs a shell fact fails closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NoEnvironment;

impl CreatorEnvironment for NoEnvironment {
    fn creator_inputs(
        &self,
        _state: &EngineState,
        _cmd: &CreatorCommand,
        _ctx: &Ctx,
    ) -> CreatorInputs {
        CreatorInputs {
            unresolved_imports: 0,
            probes: ProbeSet::absent(),
            sod: SodPreview::default(),
            vault: VaultChecks::default(),
            tenant_admins: BTreeSet::new(),
            ports: PortPresence::default(),
            theme: Theme::m4_default(),
            profile: None,
        }
    }
}

/// The position of a creator command's kind, for hashing an engine
/// command.
pub(crate) fn creator_kind(cmd: &CreatorCommand) -> u8 {
    match cmd {
        CreatorCommand::OpenDraft { .. } => 0,
        CreatorCommand::ApplyStart { .. } => 1,
        CreatorCommand::SaveFields { .. } => 2,
        CreatorCommand::AcceptNarrative { .. } => 3,
        CreatorCommand::Invite { .. } => 4,
        CreatorCommand::WithdrawInvitation { .. } => 5,
        CreatorCommand::AcknowledgeWarning { .. } => 6,
        CreatorCommand::RequestActivation { .. } => 7,
        CreatorCommand::ApproveActivation { .. } => 8,
        CreatorCommand::SaveAsTenantTemplate { .. } => 9,
        CreatorCommand::AcceptInvitation { .. } => 10,
        CreatorCommand::OverrideActivation { .. } => 11,
        CreatorCommand::EditNarrative { .. } => 12,
    }
}

/// Why a creator command failed, with the creator's own reason where it
/// has one. [`Refusal`] is the engine's form of it, through
/// [`CreatorFailure::refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CreatorFailure {
    /// The creator refused the command.
    Creator(CreatorRefusal),
    /// The core refused a composed command, or the engine refused the
    /// command before the creator read it.
    Core(Refusal),
}

impl CreatorFailure {
    /// The engine refusal of this failure. A creator refusal maps to the
    /// rule it serves. I-66 refusals name `RuleRef::I66`, and I-67
    /// refusals `RuleRef::I67`.
    pub fn refusal(self) -> Refusal {
        match self {
            CreatorFailure::Core(r) => r,
            CreatorFailure::Creator(c) => creator_refusal(c),
        }
    }
}

/// What a refusal says about P-81 (NOTE 11).
pub(crate) const fn open_period_detail(r: OpenPeriodRefusal) -> RefusalDetail {
    match r {
        OpenPeriodRefusal::BelowProfile => RefusalDetail::MinimumOpenPeriodBelowProfile,
        OpenPeriodRefusal::Unreadable => RefusalDetail::MinimumOpenPeriodUnreadable,
    }
}

/// The engine refusal of a creator refusal.
pub fn creator_refusal(c: CreatorRefusal) -> Refusal {
    use CreatorRefusal as C;
    use RefusalReason as Why;
    let (rule, why) = match c {
        C::UnknownDraft | C::UnknownSource | C::UnknownInvitation => {
            (RuleRef::Input, Why::UnknownEntity)
        }
        C::DraftExists | C::InvitationExists | C::TemplateExists => {
            (RuleRef::Ledger, Why::IdReused)
        }
        // A draft command on an active programme is a state guard: the
        // transition row, never I-66, which only a draft programme names.
        C::AlreadyActive => (RuleRef::Row, Why::WrongState),
        C::NoLiveRequest => (RuleRef::I66, Why::WrongState),
        C::StaleRevision | C::AlreadyAccepted => (RuleRef::Input, Why::WrongState),
        C::NotAnAccount | C::NotTenantAdmin => (RuleRef::Actor, Why::WrongActor),
        C::NotProgrammeManager => (RuleRef::Actor, Why::BindingInactive),
        C::NothingToSave | C::RoleNotInvitable | C::InvitationDates => {
            (RuleRef::Input, Why::InvalidValue)
        }
        C::CapAboveCeiling { .. } => (RuleRef::I50, Why::InvalidValue),
        C::OpenPeriod(_) => (
            RuleRef::Param(fstp_domain::policy::ParamId::P81),
            Why::InvalidValue,
        ),
        C::ProvenanceNotManual => (RuleRef::I65, Why::InvalidValue),
        C::NotAWarning => (RuleRef::I66, Why::InvalidValue),
        C::Uncleared(_) => (RuleRef::I66, Why::GuardFailed),
        C::ApproverIsBuilder => (RuleRef::I67, Why::GuardFailed),
        // ADR-022: the override is a builder admin's only.
        C::NotABuilder => (RuleRef::I67, Why::WrongActor),
        C::ApproverUnverified | C::SameIdentity | C::BuilderUnverified => {
            (RuleRef::I67, Why::VaultRefused)
        }
        C::VaultAnswerMissing => (RuleRef::FactsIncomplete, Why::AnswerMissing),
        C::Unavailable(_) => (RuleRef::NotImplemented, Why::NotImplemented),
    };
    let refusal = Refusal::new(rule, why);
    match c {
        // I-50 at save names both values (Daniel's answer of 2026-10-31,
        // M4 design section 15.0), so every caller of the engine, the API
        // included, can show them.
        C::CapAboveCeiling { p05, p58 } => {
            refusal.naming(RefusalDetail::CapAboveCeiling { p05, p58 })
        }
        C::OpenPeriod(r) => refusal.naming(open_period_detail(r)),
        _ => refusal,
    }
}

/// Whether the creator command reads the validation report, and so the
/// vault answers of its builders.
fn reads_report(cmd: &CreatorCommand) -> bool {
    matches!(
        cmd,
        CreatorCommand::AcknowledgeWarning { .. }
            | CreatorCommand::RequestActivation { .. }
            | CreatorCommand::ApproveActivation { .. }
            | CreatorCommand::OverrideActivation { .. }
    )
}

/// The account of the actor, if any.
fn actor_account(ctx: &Ctx) -> Option<AccountId> {
    match ctx.actor {
        Actor::Account(a) => Some(a),
        Actor::System(_) => None,
    }
}

/// The approver an approval names: the actor of an `ApproveActivation`
/// or of an `OverrideActivation` (ADR-022).
fn approver(cmd: &CreatorCommand, ctx: &Ctx) -> Option<AccountId> {
    match cmd {
        CreatorCommand::ApproveActivation { .. } | CreatorCommand::OverrideActivation { .. } => {
            actor_account(ctx)
        }
        _ => None,
    }
}

/// The creator's own vault questions of `cmd`.
fn creator_questions(state: &EngineState, cmd: &CreatorCommand, ctx: &Ctx) -> Vec<Query> {
    if !reads_report(cmd) {
        return Vec::new();
    }
    let q = vault_questions(&state.creator, cmd.programme(), approver(cmd, ctx));
    let mut out: Vec<Query> = q
        .is_verified
        .iter()
        .map(|a| Query::IsVerified { account: *a })
        .collect();
    if let Some((subject, others)) = q.same_identity
        && !is_override(cmd)
    {
        out.push(Query::SameIdentityAsAny { subject, others });
    }
    out
}

/// Whether `cmd` is the override of I-67 (ADR-022), which asks no
/// `SameIdentityAsAny` question: it lifts the second-person rule only.
fn is_override(cmd: &CreatorCommand) -> bool {
    matches!(cmd, CreatorCommand::OverrideActivation { .. })
}

/// The refusal of a high-risk creator command that arrives through MCP
/// (I-85). The composed core commands are refused by the core too.
fn mcp_guard(cmd: &CreatorCommand, ctx: &Ctx) -> Result<(), Refusal> {
    if ctx.via == Via::Mcp && cmd.high_risk() {
        return Err(Refusal::new(RuleRef::I85, RefusalReason::NotThroughMcp));
    }
    Ok(())
}

/// The inputs the creator reads: the environment's, with the engine's own
/// facts in place of the parts the engine owns.
fn engine_inputs(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    answers: &Answers,
    env: &dyn CreatorEnvironment,
) -> CreatorInputs {
    let programme = cmd.programme();
    let mut inputs = env.creator_inputs(state, cmd, ctx);
    inputs.unresolved_imports = state
        .import
        .unresolved(fstp_import::ProgrammeRef::from_raw(programme.raw()));
    let mut is_verified = BTreeMap::new();
    let mut same_identity = BTreeMap::new();
    if reads_report(cmd) {
        let q = vault_questions(&state.creator, programme, approver(cmd, ctx));
        for a in &q.is_verified {
            if let Some(ans) = answers.get(&Query::IsVerified { account: *a }) {
                is_verified.insert(*a, ans.holds);
            }
        }
        if let Some((subject, others)) = q.same_identity
            && !is_override(cmd)
        {
            let query = Query::SameIdentityAsAny { subject, others };
            if let Some(ans) = answers.get(&query) {
                same_identity.insert(subject, ans.holds);
            }
        }
    }
    inputs.vault.is_verified = is_verified;
    inputs.vault.same_identity = same_identity;
    inputs
}

/// The vault questions of `cmd` (module documentation): the creator's
/// own, then the predicted questions of the composed core commands.
pub fn creator_queries(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    env: &dyn CreatorEnvironment,
) -> Result<Vec<Query>, Refusal> {
    mcp_guard(cmd, ctx)?;
    let mut out = creator_questions(state, cmd, ctx);
    for c in predicted_core(state, cmd, ctx, env) {
        // A core refusal here is left to the decision, which gives the
        // creator's reason first.
        let asked = if cmd_is_approval(cmd) {
            fstp_domain::queries(&state.core, &c, ctx)
        } else {
            fstp_domain::queries_creator_save(&state.core, &c, ctx)
        };
        if let Ok(qs) = asked {
            for q in qs {
                if !out.contains(&q) {
                    out.push(q);
                }
            }
        }
    }
    Ok(out)
}

/// The core commands `cmd` composes, predicted before the vault answers.
fn predicted_core(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    env: &dyn CreatorEnvironment,
) -> Vec<fstp_domain::Command> {
    match cmd {
        CreatorCommand::ApproveActivation {
            programme,
            revision,
            decision,
        } => {
            let Some(d) = state.creator.draft(*programme) else {
                return Vec::new();
            };
            if actor_account(ctx).is_none() {
                return Vec::new();
            }
            vec![fstp_domain::Command::ActivateProgramme {
                programme: *programme,
                decision: *decision,
                report: ReportDigest::from_bytes([0; 32]),
                revision: revision.seq(),
                creator_builders: d.builders().clone(),
                override_reason: None,
            }]
        }
        CreatorCommand::OverrideActivation {
            programme,
            revision,
            decision,
            reason,
        } => {
            let Some(d) = state.creator.draft(*programme) else {
                return Vec::new();
            };
            if actor_account(ctx).is_none() {
                return Vec::new();
            }
            vec![fstp_domain::Command::ActivateProgramme {
                programme: *programme,
                decision: *decision,
                report: ReportDigest::from_bytes([0; 32]),
                revision: revision.seq(),
                creator_builders: d.builders().clone(),
                override_reason: Some(*reason),
            }]
        }
        c if reads_report(c) => Vec::new(),
        _ => {
            let inputs = engine_inputs(state, cmd, ctx, &Answers::new(), env);
            match fstp_creator::decide_creator(&state.core, &state.creator, cmd, ctx, &inputs) {
                Ok(d) => d.core,
                Err(_) => Vec::new(),
            }
        }
    }
}

/// The reference the core `ActivateProgramme` keeps for the creator's
/// report (module documentation): the programme id, the revision count,
/// the revision's ledger entry and the row count, big-endian.
pub fn report_ref(report: &fstp_creator::ReportDigest) -> ReportDigest {
    let mut b = [0u8; 32];
    let rev: DraftRevision = report.revision();
    let rows = u32::try_from(report.rows().len()).unwrap_or(u32::MAX);
    let parts: [&[u8]; 4] = [
        &report.programme().raw().to_be_bytes(),
        &rev.seq().to_be_bytes(),
        &rev.entry().raw().to_be_bytes(),
        &rows.to_be_bytes(),
    ];
    for (slot, byte) in b.iter_mut().zip(parts.into_iter().flatten()) {
        *slot = *byte;
    }
    ReportDigest::from_bytes(b)
}

/// The core `ActivateProgramme` of an approval (D2e). The approver is the
/// actor of the entry, and the creator's builders are its
/// `creator_builders`, so the core guard checks them again (I-67).
pub fn activate_command(approved: &ActivationApproved) -> fstp_domain::Command {
    fstp_domain::Command::ActivateProgramme {
        programme: approved.programme(),
        decision: approved.decision(),
        report: report_ref(approved.report()),
        revision: approved.revision().seq(),
        creator_builders: approved.builders().clone(),
        override_reason: None,
    }
}

/// The core `ActivateProgramme` of an override of I-67 (ADR-022). The
/// overriding admin is the actor of the entry, and the reason travels to
/// the core, whose guard admits a builder only with it.
pub fn override_command(o: &ActivationOverridden) -> fstp_domain::Command {
    fstp_domain::Command::ActivateProgramme {
        programme: o.programme(),
        decision: o.decision(),
        report: report_ref(o.report()),
        revision: o.revision().seq(),
        creator_builders: o.builders().clone(),
        override_reason: Some(o.reason()),
    }
}

/// Whether the core `ProgrammeActivated` `pa` is the activation of the
/// override `o` (ADR-022): the same programme, decision, revision,
/// report, actor and reason, with the creator's builders among its own.
pub fn pairs_with_override(
    o: &ActivationOverridden,
    pa: &fstp_domain::record::ProgrammeActivated,
) -> bool {
    pa.programme() == o.programme()
        && pa.decision() == o.decision()
        && pa.revision() == o.revision().seq()
        && pa.report() == report_ref(o.report())
        && pa.approver() == o.by()
        && pa.override_reason() == Some(o.reason())
        && o.builders().is_subset(pa.builders())
}

/// Whether the core `ProgrammeActivated` `pa` is the activation of the
/// approval `approved` (D2e): the same programme, decision, revision,
/// report and approver, with the creator's builders among its own.
pub fn pairs_with(
    approved: &ActivationApproved,
    pa: &fstp_domain::record::ProgrammeActivated,
) -> bool {
    pa.programme() == approved.programme()
        && pa.decision() == approved.decision()
        && pa.revision() == approved.revision().seq()
        && pa.report() == report_ref(approved.report())
        && pa.approver() == approved.approver()
        && pa.override_reason().is_none()
        && approved.builders().is_subset(pa.builders())
}

/// Whether the creator command is the approval, whose composed core
/// command is the activation. Every other creator command composes the
/// core commands of a save on the draft.
fn cmd_is_approval(cmd: &CreatorCommand) -> bool {
    matches!(
        cmd,
        CreatorCommand::ApproveActivation { .. } | CreatorCommand::OverrideActivation { .. }
    )
}

/// Decides `cmd` on `core` and folds its records into `core`, as one
/// composed command of the entry. Its questions must be among `answers`.
pub(crate) fn decide_core(
    core: &mut State,
    cmd: &fstp_domain::Command,
    ctx: &Ctx,
    answers: &Answers,
) -> Result<Vec<CoreRecord>, Refusal> {
    decide_composed(core, cmd, ctx, answers, false)
}

/// [`decide_core`] of a core command composed from a creator save on a
/// draft when `save` holds. The domain then counts an `EditPolicy` of a
/// draft programme as drafting under P-77 (Daniel's answer of
/// 2026-10-31, M4 design section 15.0), so an agent may save draft
/// fields through MCP under "draft only".
fn decide_composed(
    core: &mut State,
    cmd: &fstp_domain::Command,
    ctx: &Ctx,
    answers: &Answers,
    save: bool,
) -> Result<Vec<CoreRecord>, Refusal> {
    let asked = if save {
        fstp_domain::queries_creator_save(core, cmd, ctx)?
    } else {
        fstp_domain::queries(core, cmd, ctx)?
    };
    if asked.iter().any(|q| answers.get(q).is_none()) {
        return Err(Refusal::new(
            RuleRef::FactsIncomplete,
            RefusalReason::AnswerMissing,
        ));
    }
    let records = if save {
        fstp_domain::decide_creator_save(core, cmd, ctx, answers)?
    } else {
        fstp_domain::decide(core, cmd, ctx, answers)?
    };
    for r in &records {
        fstp_domain::apply(core, Seq::from_raw(1), ctx.now, r)
            .map_err(|_| Refusal::new(RuleRef::Ledger, RefusalReason::WrongState))?;
    }
    Ok(records)
}

/// The vault questions of a stage 2 revision (R-EV-05): those of its
/// plan, then those of its submission on the state after the plan. The
/// submission's questions are predicted only when the plan asks none, so
/// its records are known without an answer. A composed command whose
/// questions were not asked is refused with `FactsIncomplete`.
pub(crate) fn revision_queries(
    state: &EngineState,
    r: &crate::Stage2Revision,
    ctx: &Ctx,
) -> Result<Vec<Query>, Refusal> {
    let [plan, submit] = r.commands();
    let mut out = fstp_domain::queries(&state.core, &plan, ctx)?;
    if out.is_empty() {
        let mut scratch = state.core.clone();
        if decide_composed(&mut scratch, &plan, ctx, &Answers::new(), false).is_ok() {
            out.extend(fstp_domain::queries(&scratch, &submit, ctx)?);
        }
    }
    Ok(out)
}

/// Decides a stage 2 revision in one entry (R-EV-05, NOTE 1): the plan's
/// records, then the submission's, each decided on the state after the
/// earlier ones. Nothing is recorded on a failure.
pub(crate) fn decide_revision(
    state: &EngineState,
    r: &crate::Stage2Revision,
    ctx: &Ctx,
    answers: &Answers,
) -> Result<Vec<Record>, Refusal> {
    let mut scratch = state.core.clone();
    let mut out = Vec::new();
    for c in r.commands() {
        let records = decide_composed(&mut scratch, &c, ctx, answers, false)?;
        out.extend(records.into_iter().map(Record::Core));
    }
    Ok(out)
}

/// Decides a creator command in one entry (module documentation). Nothing
/// is recorded on a failure.
pub fn decide_creator_command(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    answers: &Answers,
    env: &dyn CreatorEnvironment,
) -> Result<Vec<Record>, CreatorFailure> {
    mcp_guard(cmd, ctx).map_err(CreatorFailure::Core)?;
    let inputs = engine_inputs(state, cmd, ctx, answers, env);
    let CreatorDecision { records, core } =
        fstp_creator::decide_creator(&state.core, &state.creator, cmd, ctx, &inputs)
            .map_err(CreatorFailure::Creator)?;
    let mut scratch = state.core.clone();
    let mut out: Vec<Record> = Vec::new();
    let mut tail: Vec<Record> = Vec::new();
    for r in records {
        if let CreatorRecord::ActivationApproved(a) = &r {
            for (q, ans) in approval_outcomes(state, cmd, ctx, answers) {
                tail.push(Record::Core(CoreRecord::VaultOutcome {
                    kind: q.kind(),
                    digest: ans.digest,
                    holds: ans.holds,
                    epoch: ans.epoch,
                }));
            }
            let records = decide_core(&mut scratch, &activate_command(a), ctx, answers)
                .map_err(CreatorFailure::Core)?;
            tail.extend(records.into_iter().map(Record::Core));
        }
        if let CreatorRecord::ActivationOverridden(o) = &r {
            for (q, ans) in approval_outcomes(state, cmd, ctx, answers) {
                tail.push(Record::Core(CoreRecord::VaultOutcome {
                    kind: q.kind(),
                    digest: ans.digest,
                    holds: ans.holds,
                    epoch: ans.epoch,
                }));
            }
            let records = decide_core(&mut scratch, &override_command(o), ctx, answers)
                .map_err(CreatorFailure::Core)?;
            tail.extend(records.into_iter().map(Record::Core));
        }
        out.push(Record::Creator(r));
    }
    for c in &core {
        if matches!(c, fstp_domain::Command::ActivateProgramme { .. }) {
            // Only an approval composes the activation (D2e).
            return Err(CreatorFailure::Core(Refusal::new(
                RuleRef::I66,
                RefusalReason::WrongActor,
            )));
        }
        let records = decide_composed(&mut scratch, c, ctx, answers, !cmd_is_approval(cmd))
            .map_err(CreatorFailure::Core)?;
        out.extend(records.into_iter().map(Record::Core));
    }
    if let Some(r) = terms_record(state, cmd, ctx) {
        out.push(Record::Core(r));
    }
    out.extend(tail);
    Ok(out)
}

/// The core `TermsAccepted` of an accepted invitation (J2, lane inv): the
/// actor's account, the invited role and the terms the shell showed.
/// `None` for every other command. The creator decided the acceptance
/// before, so the invitation is live and open here.
fn terms_record(state: &EngineState, cmd: &CreatorCommand, ctx: &Ctx) -> Option<CoreRecord> {
    let CreatorCommand::AcceptInvitation {
        programme,
        invitation,
        version,
        terms,
    } = cmd
    else {
        return None;
    };
    let role = state
        .creator
        .draft(*programme)?
        .invitations()
        .get(invitation)?
        .role;
    Some(CoreRecord::TermsAccepted {
        account: actor_account(ctx)?,
        programme: *programme,
        role,
        invitation: fstp_domain::id::RoleInvitationId::from_raw(invitation.raw()),
        version: *version,
        terms: *terms,
    })
}

/// The accepted confidentiality terms that a grant of `role` to `account`
/// on `programme` is composed from (J2, "Confidentiality on binding",
/// lane inv): the version and the stored text of the `TermsAccepted` of a
/// live invitation of that role, accepted by that account. `None` when no
/// such record exists, and then no grant of the role is composed.
///
/// Interim, pending Daniel: the shell composes the grant through this
/// lookup. The driver does not refuse a core `GrantRole` without it, since
/// the M2 world and its test setups grant roles with no invitation.
pub fn terms_accepted(
    state: &EngineState,
    account: AccountId,
    programme: ProgrammeId,
    role: fstp_domain::roles::Role,
) -> Option<(u32, fstp_domain::id::TextRef)> {
    state
        .creator
        .draft(programme)?
        .live_invitations()
        .find(|(_, i)| i.role == role && i.accepted == Some(account))
        .and_then(|(_, i)| i.terms)
}

/// The `IsVerified` answers an approval read, in account order.
fn approval_outcomes(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    answers: &Answers,
) -> Vec<(Query, fstp_domain::oracle::Answer)> {
    let q = vault_questions(&state.creator, cmd.programme(), approver(cmd, ctx));
    q.is_verified
        .iter()
        .filter_map(|a| {
            let query = Query::IsVerified { account: *a };
            answers.get(&query).map(|ans| (query.clone(), ans.clone()))
        })
        .collect()
}

/// Why a composition failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ComposeError {
    /// Kept for the lanes that code against the W0 stub. Neither
    /// composition of this crate returns it.
    NotImplemented(&'static str),
    /// No programme with this id exists in the core state.
    UnknownProgramme,
    /// The programme has no approved creator decision: no
    /// `ActivationApproved` built from an `ActivationClearance` (I-66,
    /// I-67).
    NoApprovedDecision,
    /// No call with this id exists in the core state.
    UnknownCall,
    /// The call is already published, so a second Guide would follow
    /// (I-52, design section 3.10).
    AlreadyPublished,
    /// The recomputed validation report of the call's programme is not
    /// clean, or no report can be computed (I-51, I-52).
    NoCleanReport,
}

impl core::fmt::Display for ComposeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ComposeError::NotImplemented(op) => write!(f, "{op} is not implemented"),
            ComposeError::UnknownProgramme => f.write_str("unknown programme"),
            ComposeError::NoApprovedDecision => {
                f.write_str("the programme has no approved creator decision")
            }
            ComposeError::UnknownCall => f.write_str("unknown call"),
            ComposeError::AlreadyPublished => f.write_str("the call is already published"),
            ComposeError::NoCleanReport => {
                f.write_str("the programme has no clean validation report")
            }
        }
    }
}

impl std::error::Error for ComposeError {}

/// Composes the activation of a draft programme from a folded approval
/// (I-66, I-67).
///
/// It refuses an unknown programme with
/// [`ComposeError::UnknownProgramme`]. An approval folds only in the entry
/// that activates its programme, so the folded state never holds an
/// approval still to compose. Every other programme is refused with
/// [`ComposeError::NoApprovedDecision`]. The engine composes the
/// activation inside the approval's own entry, through
/// [`decide_creator_command`] and [`activate_command`].
pub fn activation(state: &EngineState, programme: ProgrammeId) -> Result<Command, ComposeError> {
    if state.core.policy().programme(programme).is_none() {
        return Err(ComposeError::UnknownProgramme);
    }
    Err(ComposeError::NoApprovedDecision)
}

/// Composes the publication of a call with its Guide record (I-51, I-52,
/// R-GA-01).
///
/// It refuses an unknown call with [`ComposeError::UnknownCall`] and a
/// published one with [`ComposeError::AlreadyPublished`]. It refuses every
/// other call with [`ComposeError::NoCleanReport`]: the Guide renderer
/// that yields the `GuidePublished` record is a W0 stub (module
/// documentation). Whether the call's publication is approved stays the
/// core `PublishCall` guard's question (R-PC-03).
pub fn publication(state: &EngineState, call: CallId) -> Result<Command, ComposeError> {
    let view = fstp_domain::programme::call(&state.core, call).ok_or(ComposeError::UnknownCall)?;
    if view.status() == CallStatus::Published {
        return Err(ComposeError::AlreadyPublished);
    }
    Err(ComposeError::NoCleanReport)
}

// ---------------------------------------------------------------------------
// The Guide at publication (R-GA-01, I-52, I-53, design section 3.10).
// ---------------------------------------------------------------------------

/// The facts the shell supplies for the Guide of a call at its
/// publication (R-GA-01, I-52, design section 3.10).
///
/// The engine binds and renders the Guide itself over the state with the
/// publication folded, so the completeness check runs in the publication
/// entry (I-52). The shell supplies only what the core state does not
/// hold, and the digest function: `fstp-crypto` is outside the engine's
/// dependencies (M2 layering rule 1).
#[derive(Clone, Debug)]
pub struct GuideFacts {
    /// The parsed Guide template of the programme's funder profile, from
    /// the cell's profile source.
    pub template: fstp_guide::Template,
    /// The programme's compiled spec. `None` compiles the creator draft of
    /// the programme ([`draft_compiled`]).
    pub compiled: Option<fstp_programme::Compiled>,
    /// The call's public identifier.
    pub identifier: String,
    /// The `https:` address applicants create an account on.
    pub platform_url: String,
    /// The data protection summary: the tenant's override or the
    /// platform default (`fstp_tenant::TenantSettings::guide_notice`).
    pub data_protection_summary: String,
    /// The privacy statement address, from the same source.
    pub privacy_statement_url: String,
    /// The stored texts the Guide may read, by text id.
    pub texts: BTreeMap<fstp_domain::id::TextId, String>,
    /// SHA-256 through `fstp-crypto`, which the shell passes in.
    pub digest: fn(&[u8]) -> [u8; 32],
    /// Whether the cell has a pre-check provider: its `Precheck` port is
    /// present (Q38, M7). The Guide then describes the available check
    /// in place of the Q38 C note. Only Guides published after this
    /// field arrived carry it, since a published Guide is never bound
    /// again (I-53).
    pub precheck_available: bool,
}

/// The stored texts of [`GuideFacts`].
struct FactTexts<'a>(&'a BTreeMap<fstp_domain::id::TextId, String>);

impl fstp_guide::StoredTexts for FactTexts<'_> {
    fn text(&self, text: fstp_domain::id::TextRef) -> Option<&str> {
        self.0.get(&text.id()).map(String::as_str)
    }
}

/// The compiled spec of the creator draft of `programme`, under its
/// funder profile and the head policy's ids, or `None` without a draft or
/// when it does not compile. The public pages compile it the same way.
pub fn draft_compiled(
    state: &EngineState,
    programme: ProgrammeId,
) -> Option<fstp_programme::Compiled> {
    let draft = state.creator.draft(programme)?;
    let view = fstp_creator::draft_view(&state.core, &state.creator, programme)?;
    let head = fstp_domain::policy::head(&state.core, programme)?;
    let profile = fstp_programme::FunderProfile::for_policy_ref(draft.profile())?;
    let spec = fstp_programme::decode_spec(view.spec.to_compact().as_bytes()).ok()?;
    fstp_programme::compile(
        &spec,
        &profile,
        fstp_programme::CompileIds::new(programme, head.id, head.parent),
    )
    .ok()
}

/// The refusal of a publication whose Guide does not bind (I-52).
const fn no_guide() -> Refusal {
    Refusal::new(RuleRef::I52, RefusalReason::GuardFailed)
}

/// The records of a decided core command, with the Guide of a
/// publication after them (R-GA-01, I-52, D2e).
///
/// For a `PublishCall` whose shell supplies [`GuideFacts`], the engine
/// folds the decided records into a copy of the core state, binds the
/// Guide over it and appends `GuidePublished` with the canonical document,
/// its digest and the page. A Guide that lacks a required section, or a
/// placeholder that does not resolve, refuses the publication with I-52,
/// so nothing is appended. Every other command keeps its records.
///
/// A shell that supplies no facts gets the I-52 refusal, since the fold
/// refuses a `CallPublished` without its `GuidePublished` (D2e, Daniel's
/// decision of 2026-11-15).
pub(crate) fn with_guide(
    state: &EngineState,
    cmd: &fstp_domain::Command,
    at: fstp_domain::time::Timestamp,
    mut records: Vec<Record>,
    env: &dyn CreatorEnvironment,
) -> Result<Vec<Record>, Refusal> {
    let fstp_domain::Command::PublishCall { call, .. } = cmd else {
        return Ok(records);
    };
    let Some(facts) = env.guide_facts(state, *call) else {
        return Err(no_guide());
    };
    let mut post = state.core.clone();
    for r in &records {
        if let Record::Core(c) = r {
            fstp_domain::apply(&mut post, Seq::from_raw(u64::MAX), at, c)
                .map_err(|_| no_guide())?;
        }
    }
    let programme = fstp_domain::programme::call(&post, *call)
        .ok_or_else(no_guide)?
        .programme();
    let compiled = match facts.compiled {
        Some(c) => c,
        None => draft_compiled(state, programme).ok_or_else(no_guide)?,
    };
    let texts = FactTexts(&facts.texts);
    let source = fstp_guide::GuideSource {
        template: &facts.template,
        compiled: &compiled,
        identifier: &facts.identifier,
        platform_url: &facts.platform_url,
        data_protection_summary: Some(&facts.data_protection_summary),
        privacy_statement_url: Some(&facts.privacy_statement_url),
        texts: &texts,
        precheck_available: facts.precheck_available,
    };
    let rendered = fstp_guide::publication_guide(&post, *call, &source).map_err(|_| no_guide())?;
    let canonical = String::from_utf8(rendered.canonical().to_vec()).map_err(|_| no_guide())?;
    let digest = fstp_domain::id::ContentDigest::from_bytes((facts.digest)(canonical.as_bytes()));
    records.push(Record::Core(fstp_domain::Record::GuidePublished {
        call: *call,
        version: fstp_domain::programme::GUIDE_VERSION,
        digest,
        canonical,
        page: rendered.html().as_str().to_owned(),
    }));
    Ok(records)
}

// ---------------------------------------------------------------------------
// Shell helpers: the SoD previews and the profile name, shared by every
// shell that supplies a `CreatorEnvironment` (the API test kit's fake cell
// and `fstp-cell`).

/// What the SoD preview of one invitation needs (design 3.2, module
/// documentation "Readings").
enum PreviewCase {
    /// The invited binding is held already. Its grant passed its SoD
    /// guards, and a second grant would be refused as a duplicate (M4
    /// design 15.0), which is no SoD outcome.
    Held,
    /// The guard refused before any vault question.
    Refused(RuleRef),
    /// The grant asks `queries`.
    Ask {
        grant: Box<fstp_domain::Command>,
        granter: Ctx,
        queries: Vec<Query>,
    },
}

/// The SoD preview cases of the draft of `cmd`: one per target of
/// `fstp_creator::preview_targets`, as the draft's opener would grant it at
/// `ctx.now`. `is_admin` tells the attested tenant admins. The grant
/// carries a placeholder binding id and confidentiality reference, which
/// no SoD guard reads.
fn preview_cases(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    is_admin: &dyn Fn(AccountId) -> bool,
) -> Vec<(fstp_creator::InvitationId, PreviewCase)> {
    let programme = cmd.programme();
    let Some(draft) = state.creator.draft(programme) else {
        return Vec::new();
    };
    let granter = Ctx {
        actor: Actor::Account(draft.opener()),
        tenant_admin: true,
        second_tenant_admin: None,
        binds_tenant_admin: false,
        ..*ctx
    };
    let mut out = Vec::new();
    for t in fstp_creator::preview_targets(&state.creator, programme) {
        let held = state.core.roster().bindings().any(|(_, b)| {
            b.account == t.account
                && b.programme == programme
                && b.role == t.role
                && b.status == fstp_domain::roles::BindingStatus::Active
        });
        if held {
            out.push((t.invitation, PreviewCase::Held));
            continue;
        }
        let grant = fstp_domain::Command::GrantRole {
            binding: fstp_domain::id::BindingId::from_raw(0),
            account: t.account,
            programme,
            role: t.role,
            start: ctx.now,
            second_admin: None,
            confidentiality: Some(fstp_domain::id::TextRef::new(
                fstp_domain::id::TextId::from_raw(0),
                fstp_domain::id::ContentDigest::from_bytes([0; 32]),
            )),
            organisation: t.organisation,
            end: None,
        };
        let granter = Ctx {
            binds_tenant_admin: is_admin(t.account),
            ..granter
        };
        let case = match fstp_domain::roles::preview_grant_queries(&state.core, &grant, &granter) {
            Err(r) => PreviewCase::Refused(r.rule),
            Ok(queries) => PreviewCase::Ask {
                grant: Box::new(grant),
                granter,
                queries,
            },
        };
        out.push((t.invitation, case));
    }
    out
}

/// The vault questions of the SoD previews of `cmd` ([`sod_previews`]), so
/// a shell that answers from a vault call asks them with the command's
/// own.
pub fn sod_preview_queries(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    is_admin: &dyn Fn(AccountId) -> bool,
) -> Vec<Query> {
    let mut out: Vec<Query> = Vec::new();
    for (_, case) in preview_cases(state, cmd, ctx, is_admin) {
        if let PreviewCase::Ask { queries, .. } = case {
            for q in queries {
                if !out.contains(&q) {
                    out.push(q);
                }
            }
        }
    }
    out
}

/// The live SoD previews of the draft of `cmd` (design 3.2): for each
/// invitation with an account, `fstp_domain::roles::preview_grant` of the
/// grant the draft's opener would make at `ctx.now`. `answer` gives the
/// vault answers of a preview's questions, or `None` when it cannot, so
/// that preview has no outcome and its invitation fails closed as
/// `InviteeRefused`. The shell records each answer it gives (NOTE 5).
pub fn sod_previews(
    state: &EngineState,
    cmd: &CreatorCommand,
    ctx: &Ctx,
    is_admin: &dyn Fn(AccountId) -> bool,
    answer: &mut dyn FnMut(&[Query]) -> Option<Answers>,
) -> SodPreview {
    let mut out = SodPreview::default();
    for (invitation, case) in preview_cases(state, cmd, ctx, is_admin) {
        let outcome = match case {
            PreviewCase::Held => Some(fstp_creator::PreviewOutcome::Admitted),
            PreviewCase::Refused(rule) => Some(fstp_creator::PreviewOutcome::Refused(rule)),
            PreviewCase::Ask {
                grant,
                granter,
                queries,
            } => answer(&queries).map(|answers| {
                match fstp_domain::roles::preview_grant(&state.core, &grant, &granter, &answers) {
                    Ok(()) => fstp_creator::PreviewOutcome::Admitted,
                    Err(r) => fstp_creator::PreviewOutcome::Refused(r.rule),
                }
            }),
        };
        if let Some(o) = outcome {
            let _ = out.outcomes.insert(invitation, o);
        }
    }
    out
}

/// The profile name of a P-53 reference, `{"profile": name, "version": n}`,
/// as a shell looks the funder profile up in its profile source.
///
/// ADR-036 section 8 (Daniel, 2026-11-23): for a profile the Guide ships,
/// the version must be one [`fstp_guide::SHIPPED_VERSIONS`] names, v1 or
/// v2 of Horizon Europe. Any other version of it names no Guide.
pub fn profile_name(p: &fstp_domain::policy::FunderProfileRef) -> Option<String> {
    let v = fstp_json::parse(p.0.as_str().as_bytes()).ok()?;
    let name = v.get("profile")?.as_str()?;
    let version = v.get("version").and_then(fstp_json::Value::as_i64);
    let known = fstp_guide::SHIPPED_VERSIONS
        .iter()
        .find(|(n, _)| *n == name)
        .is_none_or(|(_, vs)| {
            version
                .and_then(|x| u16::try_from(x).ok())
                .is_some_and(|x| vs.contains(&x))
        });
    known.then(|| name.to_owned())
}

/// The P-53 reference the funder profile of `cmd` is read from: the one
/// an opening names, or else the reference of the draft of its programme.
pub fn profile_ref(
    state: &EngineState,
    cmd: &CreatorCommand,
) -> Option<fstp_domain::policy::FunderProfileRef> {
    match cmd {
        CreatorCommand::OpenDraft { profile, .. } => Some(profile.clone()),
        other => Some(state.creator.draft(other.programme())?.profile().clone()),
    }
}

// ---------------------------------------------------------------------------
// SoD-07: a self-grant with its ledger approval (lane m3/cell-routes)
// ---------------------------------------------------------------------------

/// The refusal of a self-grant whose approval does not admit it: SoD-07.
fn sod07() -> Refusal {
    Refusal::new(RuleRef::Sod07, RefusalReason::GuardFailed)
}

/// The approver of `g` and the context its core grant is decided under.
///
/// The approval must be a recorded `SelfGrantApproved` whose approver is
/// still a tenant admin. The grant must be a `GrantRole` to the actor's
/// own account, with the dates of the `SelfGrantRequested` record the
/// approval took its id from, and it must name that approver as its
/// second admin. The tenant command `UseSelfGrantApproval` then checks
/// the grantee, programme and role, single use and expiry (TH-05). The
/// context's second tenant admin is the ledger's approver, never the
/// shell's.
fn approved_grant_ctx(
    state: &EngineState,
    g: &crate::ApprovedSelfGrant,
    ctx: &Ctx,
) -> Result<(fstp_tenant::GrantRef, Ctx), Refusal> {
    let Actor::Account(actor) = ctx.actor else {
        return Err(Refusal::new(RuleRef::Actor, RefusalReason::WrongActor));
    };
    let ts = state
        .tenant
        .state()
        .ok_or(Refusal::new(RuleRef::Ledger, RefusalReason::WrongState))?;
    let fstp_domain::Command::GrantRole {
        account,
        programme,
        role,
        start,
        end,
        second_admin,
        ..
    } = g.grant()
    else {
        return Err(Refusal::new(RuleRef::Input, RefusalReason::InvalidValue));
    };
    let approval = ts.approvals().get(&g.approval()).ok_or_else(sod07)?;
    let request = ts
        .pending_self_grants()
        .get(&g.approval())
        .ok_or_else(sod07)?;
    if *account != actor
        || request.start != *start
        || request.end != *end
        || *second_admin != Some(approval.approver)
        || approval.approver == actor
        || !ts.is_admin(approval.approver)
    {
        return Err(sod07());
    }
    let grant = fstp_tenant::GrantRef {
        grantee: *account,
        programme: *programme,
        role: *role,
    };
    let core_ctx = Ctx {
        second_tenant_admin: Some(approval.approver),
        ..*ctx
    };
    Ok((grant, core_ctx))
}

/// The vault questions of a self-grant with its approval: those of its
/// core `GrantRole`, decided under the ledger's approver. The tenant use
/// asks none.
pub(crate) fn approved_self_grant_queries(
    state: &EngineState,
    g: &crate::ApprovedSelfGrant,
    ctx: &Ctx,
) -> Result<Vec<Query>, Refusal> {
    let (_, core_ctx) = approved_grant_ctx(state, g, ctx)?;
    fstp_domain::queries(&state.core, g.grant(), &core_ctx)
}

/// Decides a self-grant with its SoD-07 approval in one entry: the
/// tenant `SelfGrantApprovalUsed`, then the core records of the
/// `GrantRole`, decided with the ledger's approver as the second tenant
/// admin. Nothing is recorded on a failure.
pub(crate) fn decide_approved_self_grant(
    state: &EngineState,
    g: &crate::ApprovedSelfGrant,
    ctx: &Ctx,
    answers: &Answers,
) -> Result<Vec<Record>, Refusal> {
    let (grant, core_ctx) = approved_grant_ctx(state, g, ctx)?;
    let use_approval =
        crate::TenantRequest::new(fstp_tenant::TenantCommand::UseSelfGrantApproval {
            approval: g.approval(),
            grant,
        });
    let mut out = crate::tenant::decide_tenant(state, &use_approval, ctx, answers)?;
    let core = fstp_domain::decide(&state.core, g.grant(), &core_ctx, answers)?;
    out.extend(core.into_iter().map(Record::Core));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-036 section 8: the Guide is read for Horizon Europe v1 and v2,
    /// and for no other version of it. A profile the Guide does not ship
    /// passes through to the shell's own source.
    #[test]
    fn adr036_q2_profile_name_knows_v1_and_v2() {
        let r = |s: &str| {
            fstp_domain::policy::FunderProfileRef(
                fstp_domain::policy::OpaqueValue::from_value(
                    &fstp_json::parse(s.as_bytes()).unwrap_or(fstp_json::Value::Null),
                )
                .unwrap_or_else(|_| panic!("{s}")),
            )
        };
        for v in [1, 2] {
            let s = format!(r#"{{"profile":"horizon-europe","version":{v}}}"#);
            assert_eq!(profile_name(&r(&s)).as_deref(), Some("horizon-europe"));
        }
        for s in [
            r#"{"profile":"horizon-europe","version":3}"#,
            r#"{"profile":"horizon-europe"}"#,
        ] {
            assert_eq!(profile_name(&r(s)), None, "{s}");
        }
        assert_eq!(
            profile_name(&r(r#"{"profile":"tenant-he","version":7}"#)).as_deref(),
            Some("tenant-he")
        );
    }

    /// I-66, D2e: the empty state has no programme to activate.
    #[test]
    fn i66_genesis_activation_names_the_unknown_programme() {
        assert_eq!(
            activation(&EngineState::genesis(), ProgrammeId::from_raw(1)),
            Err(ComposeError::UnknownProgramme)
        );
    }

    /// I-52, D2e: the empty state has no call to publish.
    #[test]
    fn i52_genesis_publication_names_the_unknown_call() {
        assert_eq!(
            publication(&EngineState::genesis(), CallId::from_raw(1)),
            Err(ComposeError::UnknownCall)
        );
    }

    /// I-66: every I-66 and I-67 creator refusal names its rule.
    #[test]
    fn i66_i67_creator_refusals_name_their_rule() {
        use fstp_creator::{CheckId, Uncleared};
        for (c, rule) in [
            (
                CreatorRefusal::Uncleared(Uncleared::Failure(CheckId::FieldUnset)),
                RuleRef::I66,
            ),
            (CreatorRefusal::NoLiveRequest, RuleRef::I66),
            (CreatorRefusal::ApproverIsBuilder, RuleRef::I67),
            (CreatorRefusal::SameIdentity, RuleRef::I67),
            (CreatorRefusal::BuilderUnverified, RuleRef::I67),
            (CreatorRefusal::ApproverUnverified, RuleRef::I67),
            (CreatorRefusal::ProvenanceNotManual, RuleRef::I65),
        ] {
            assert_eq!(creator_refusal(c).rule, rule, "{c:?}");
        }
    }

    /// I-66, test plan authorisation matrix row: a creator command on an
    /// active programme is a state guard, so it names no I-66 refusal,
    /// which the matrix reads as a draft programme.
    #[test]
    fn i66_creator_command_on_an_active_programme_is_a_state_guard() {
        let r = creator_refusal(CreatorRefusal::AlreadyActive);
        assert_ne!(r.rule, RuleRef::I66);
        assert_eq!(r.rule, RuleRef::Row);
        assert_eq!(r.reason, RefusalReason::WrongState);
    }
}
