//! The M5 operations that are not core commands, and the M5 reads (M5
//! design section 5, lane L-API).
//!
//! - The contract commands of the `Contract` envelope: draft, clause
//!   changes, send, sign, the advanced route approval and the decline.
//!   The cell renders every revision (R-CT-01) and keeps the bytes
//!   write-once by SHA-256 (I-30). A signature comes from the
//!   `SignaturePort` this core was built with ([`super::State`]). A core
//!   built without one refuses every signature with a typed error, so
//!   nothing falls back to a platform-made signature (12.1, Q2).
//! - The funder reports of the `Report` envelope (R-RP-01, R-RP-03,
//!   R-RP-04, I-44).
//! - The vault tickets for bank details and hardship evidence. The API
//!   only opens the vault origin page; no value passes through it (I-86).
//!
//! Every operation here is web only: none has a tool, so MCP refuses it
//! as not exposed before this module runs (I-85).
//!
//! Interim readings of lane L-API, pending Daniel:
//!
//! - The contract parties are the lead, the guardian of a minor-flagged
//!   proposal (R-CT-02) and the first Contract signatory of the
//!   programme. Team members do not sign yet.
//! - The terms are the text of the template the call froze (P-29), then
//!   each accepted clause change. `TODO(legal)`: the clause texts come from the signed
//!   grant agreement and legal review (`contracts.md`, I-49).
//! - In test and demo cells the server prepares the signature increment
//!   that the signer's LibPDF Worker prepares in production (M5 design
//!   section 3.1). Both have the one shape the increment verifier takes.
//! - Terms, clause texts and revisions live in this core's memory, as the
//!   M4 workspaces do, until the `doc.blob` adapter reaches the API core.

use std::collections::BTreeMap;
use std::sync::Arc;

use fstp_access::{GrantKind, ReadKind, ReadOp, ReadTarget};
use fstp_contract::{
    BlobKind, BlobStore, ContractCommand, ContractStatus, ContractTerms, Digest, MemBlobStore,
    Party, PartyRole, Route, Side, SignatureDeclaration, SignaturePort, SignerRef, TermsBlock,
    VersionState,
};
use fstp_domain::ContractTemplate;
use fstp_domain::assignment::{AssignmentKind, AssignmentStatus};
use fstp_domain::command::Via;
use fstp_domain::id::{AccountId, CallId, ContractId, ProgrammeId, ProposalId, RequestId};
use fstp_domain::payment::{RequestStatus, RequestSummary};
use fstp_domain::proposal::DeclarationWording;
use fstp_domain::roles::{BindingScope, Role};
use fstp_domain::time::Timestamp;
use fstp_engine::{Command, EngineState};
use fstp_json::Value;
use fstp_ledger::Seq;
use fstp_report::pending_wording::APPLICANT_DECLARATION;

use super::creator_ops::per_grant;
use super::{Call, Seams, dry_run, exec_failed, lock, step_up};
use crate::forms;
use crate::grant::{
    ContractView, GrantModel, GrantOverview, LineRow, PartyRow, QueueRow, ReportRow, RequestRow,
    VersionRow,
};
use crate::port::PortError;
use crate::port::{
    AsyncEngine, ExecMeta, OpName, Outcome, Vault, VerificationPurpose, VerificationRedirect,
};
use crate::{ApiError, ErrorCode, Op, OpResult, ReadModel};

/// The signature services of a test or demo cell (M5 design 3.2).
pub(crate) struct Signing {
    /// The fake wallet and QTSP.
    pub(crate) port: Box<dyn SignaturePort + Send + Sync>,
    /// The fake trusted list.
    pub(crate) trust: Box<dyn fstp_sigval::TrustedList + Send + Sync>,
}

impl std::fmt::Debug for Signing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signing(..)")
    }
}

/// A proposed clause change, kept until it is decided.
#[derive(Clone, Debug)]
struct Change {
    text: String,
    proposer: Side,
}

/// The contract terms and revisions this core rendered.
#[derive(Debug, Default)]
pub(crate) struct GrantMemory {
    terms: BTreeMap<(ContractId, u32), ContractTerms>,
    changes: BTreeMap<(ContractId, u32, u32), Change>,
    blobs: MemBlobStore,
}

/// The size of the `/Contents` placeholder of a prepared increment.
const CONTENTS_CAPACITY: usize = 8192;

fn actor() -> ApiError {
    ApiError::refused(ErrorCode::Refused, "actor")
}

fn not_found() -> ApiError {
    ApiError::refused(ErrorCode::NotFound, "Input")
}

fn wrong_state() -> ApiError {
    ApiError::refused(ErrorCode::Refused, "row")
}

fn bad() -> ApiError {
    ApiError::bad_request(forms::REQUEST_RULE)
}

// ---------------------------------------------------------------------------
// Relations
// ---------------------------------------------------------------------------

/// The programme of proposal `p`.
pub(crate) fn programme_of(state: &EngineState, p: ProposalId) -> Option<ProgrammeId> {
    forms::call_of_proposal(state, p).and_then(|c| forms::programme_of_call(state, c))
}

/// Whether `account` holds `role` in `programme` at `now`.
pub(super) fn holds(
    state: &EngineState,
    account: AccountId,
    role: Role,
    programme: Option<ProgrammeId>,
    now: Timestamp,
) -> bool {
    let Some(programme) = programme else {
        return false;
    };
    state.core.roster().bindings().any(|(_, b)| {
        b.account == account
            && b.role == role
            && b.programme == programme
            && b.scope == BindingScope::Programme
            && b.active_at(now)
    })
}

/// The holders of an active Receiving binding of `role` on `p`.
fn receiving(state: &EngineState, p: ProposalId, role: Role, now: Timestamp) -> Vec<AccountId> {
    state
        .core
        .roster()
        .bindings()
        .filter(|(_, b)| b.role == role && b.proposal() == Some(p) && b.active_at(now))
        .map(|(_, b)| b.account)
        .collect()
}

/// The first active holder of `role` in `programme`.
fn first_holder(
    state: &EngineState,
    role: Role,
    programme: ProgrammeId,
    now: Timestamp,
) -> Option<AccountId> {
    state
        .core
        .roster()
        .bindings()
        .filter(|(_, b)| {
            b.role == role
                && b.programme == programme
                && b.scope == BindingScope::Programme
                && b.active_at(now)
        })
        .map(|(_, b)| b.account)
        .min()
}

/// The latest contract of `p`.
pub(super) fn contract_of(
    state: &EngineState,
    p: ProposalId,
) -> Option<(ContractId, &fstp_contract::Contract)> {
    state
        .contracts
        .of_proposal(p)
        .max_by_key(|(id, _)| **id)
        .map(|(id, c)| (*id, c))
}

fn request_status(s: RequestStatus) -> &'static str {
    match s {
        RequestStatus::Submitted => "SUBMITTED",
        RequestStatus::ChecksFailed => "CHECKS_FAILED",
        RequestStatus::UnderReview => "UNDER_REVIEW",
        RequestStatus::ChangesRequested => "CHANGES_REQUESTED",
        RequestStatus::Accepted => "ACCEPTED",
        RequestStatus::PaymentApproved => "PAYMENT_APPROVED",
        RequestStatus::Released => "RELEASED",
        RequestStatus::Paid => "PAID",
        RequestStatus::Rejected => "REJECTED",
        RequestStatus::Withdrawn => "WITHDRAWN",
        RequestStatus::Closed => "CLOSED",
    }
}

pub(super) fn version_state(s: VersionState) -> &'static str {
    match s {
        VersionState::Drafted => "drafted",
        VersionState::Sent => "sent",
        VersionState::SignedByGrantee => "signed_by_grantee",
        VersionState::Effective => "effective",
        VersionState::Superseded => "superseded",
        VersionState::Terminated => "terminated",
    }
}

fn contract_status(s: ContractStatus) -> &'static str {
    match s {
        ContractStatus::Drafted => "drafted",
        ContractStatus::Sent => "sent",
        ContractStatus::SignedByGrantee => "signed_by_grantee",
        ContractStatus::Effective => "effective",
        ContractStatus::AmendmentPending => "amendment_pending",
        ContractStatus::Terminated => "terminated",
    }
}

pub(super) fn party_role(r: PartyRole) -> &'static str {
    match r {
        PartyRole::Lead => "lead",
        PartyRole::TeamMember => "team_member",
        PartyRole::Guardian => "guardian",
        PartyRole::Signatory => "signatory",
    }
}

/// The row of `s` as `account` reads it, with the committee outcome on each
/// milestone's deliverables read from `core` (R-PR-13). It is empty when
/// P-80 cannot be read, which also holds the approval back (I-98). It
/// gives no reason of an outcome: `payment.status` adds that.
pub(super) fn request_row(
    core: &fstp_domain::State,
    s: &RequestSummary,
    account: AccountId,
) -> RequestRow {
    use fstp_domain::payment::DeliverableStatus;
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    // R-PR-13: a milestone whose lines all ended at zero needs no acceptance.
    let at_zero = |m| {
        s.lines
            .iter()
            .filter(|l| l.milestone == m)
            .all(|l| l.decision.is_some_and(|(_, a)| a.amount().minor() == 0))
    };
    let deliverables = fstp_domain::payment::deliverables_of(core, s.request)
        .unwrap_or_default()
        .into_iter()
        .map(|(milestone, d)| {
            let (status, acceptances, needed) = match d {
                DeliverableStatus::Open {
                    acceptances,
                    needed,
                } if at_zero(milestone) => ("not_required", acceptances, needed),
                DeliverableStatus::Open {
                    acceptances,
                    needed,
                } => ("open", acceptances, needed),
                // P-80 at 0: the programme has no committee review, and
                // nobody accepted these deliverables.
                DeliverableStatus::Accepted {
                    acceptances: 0,
                    needed,
                } => ("not_required", 0, needed),
                DeliverableStatus::Accepted {
                    acceptances,
                    needed,
                } => ("accepted", acceptances, needed),
                DeliverableStatus::Rejected {
                    acceptances,
                    needed,
                } => ("rejected", acceptances, needed),
            };
            crate::grant::DeliverableRow {
                milestone,
                status,
                acceptances: count(acceptances),
                needed: count(needed),
                accepted_by_me: core
                    .payments()
                    .accepted_deliverables(s.request, milestone, account),
                reason: None,
                reason_failed: false,
            }
        })
        .collect();
    RequestRow {
        deliverables,
        milestones_accepted: core.payments().milestone_acceptor(s.request).is_some(),
        request: s.request,
        proposal: s.grant,
        status: request_status(s.status),
        kind: if s.hardship { "hardship" } else { "milestone" },
        submission_checks: s.submission_passed,
        acceptance_checks: s.acceptance_passed,
        lines: s
            .lines
            .iter()
            .map(|l| LineRow {
                line: l.line,
                milestone: l.milestone,
                requested: l.requested.amount().to_string(),
                approved: l.decision.map(|(_, a)| a.amount().to_string()),
            })
            .collect(),
    }
}

/// The paid total of `p`: the approved amounts of its released and paid
/// requests (I-64).
pub(super) fn paid_total(state: &EngineState, p: ProposalId) -> String {
    let mut total: Option<fstp_money::Amount> = None;
    for s in state.core.payments().summaries().filter(|s| s.grant == p) {
        if !s.status.paid() {
            continue;
        }
        for (_, a) in s.lines.iter().filter_map(|l| l.decision) {
            total = match total {
                None => Some(a.amount()),
                Some(t) => t.checked_add(a.amount()).ok(),
            };
        }
    }
    total.map_or_else(|| "0.00".to_owned(), |t| t.to_string())
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/// `grant.overview`, `contract.view`, `payment.status` and
/// `payment.queue`, after `authorize_read` cleared them.
pub(super) async fn read<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    kind: ReadKind,
    clearance: &fstp_access::ReadClearance,
) -> Result<GrantModel, ApiError> {
    let state = &call.state;
    let account = call.account().ok_or_else(actor)?;
    if kind == ReadKind::ListMyPaymentQueue {
        return Ok(GrantModel::Queue(queue(state, account, call.now)));
    }
    let p = forms::id_param(&op.request, "proposal")
        .map(ProposalId::from_raw)
        .ok_or_else(bad)?;
    Ok(match kind {
        ReadKind::GetGrant => {
            let money = state.core.money();
            // M5 reads follow-up: the plan and its milestones (R-PR-07).
            let plan = fstp_domain::payment::grant_milestones(&state.core, p);
            GrantModel::Overview(Box::new(GrantOverview {
                proposal: p,
                state: fstp_domain::view::proposal_state(&state.core, p)
                    .map_or("UNKNOWN", fstp_domain::StateTag::spec_name),
                determination: money.determination(p).map(|d| d.raw()),
                amount: money
                    .granted(p)
                    .or_else(|| money.reserved(p))
                    .map(|a| a.amount().to_string()),
                paid: paid_total(state, p),
                contract: contract_of(state, p).map(|(id, _)| id),
                requests: u32::try_from(
                    state
                        .core
                        .payments()
                        .summaries()
                        .filter(|s| s.grant == p)
                        .count(),
                )
                .unwrap_or(u32::MAX),
                plan: plan.as_ref().map(|v| v.plan),
                milestones: plan
                    .map(|v| {
                        v.milestones
                            .iter()
                            .map(super::grant_lists::milestone_row)
                            .collect()
                    })
                    .unwrap_or_default(),
            }))
        }
        ReadKind::GetContract => {
            let found = contract_of(state, p);
            GrantModel::Contract(ContractView {
                proposal: p,
                contract: found.map(|(id, _)| id),
                status: found.map(|(_, c)| contract_status(c.status())),
                declaration: found
                    .and_then(|(_, c)| c.latest())
                    .filter(|v| lead_must_declare(v, account))
                    .map(|_| APPLICANT_DECLARATION),
                versions: found
                    .map(|(_, c)| {
                        c.versions()
                            .iter()
                            .map(|v| VersionRow {
                                version: v.number,
                                state: version_state(v.state()),
                                parties: v
                                    .parties()
                                    .iter()
                                    .map(|x| PartyRow {
                                        field: x.field.clone(),
                                        role: party_role(x.role),
                                        signed: v.signed(&x.field),
                                        mine: x.account == account,
                                    })
                                    .collect(),
                                revisions: u32::try_from(v.revisions().len()).unwrap_or(u32::MAX),
                                digest: v.revisions().last().map(Digest::hex),
                                open_changes: v
                                    .changes()
                                    .iter()
                                    .filter(|(_, s)| **s == fstp_contract::ChangeStatus::Proposed)
                                    .map(|(c, _)| *c)
                                    .collect(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        }
        ReadKind::GetPaymentStatus => {
            GrantModel::Payments(payment_status(call, p, account, clearance).await)
        }
        _ => return Err(bad()),
    })
}

/// `payment.status` of grant `p`. A milestone whose deliverables were
/// returned or rejected shows that outcome. The grantee's own team, whom
/// the outcome addresses, also reads its reason on the web (R-PR-13). The
/// other readers of the view get no reason, and no agent gets one: it is
/// free text written by staff, which may name a bank detail (I-86).
async fn payment_status<P: Seams>(
    call: &Call<'_, P>,
    p: ProposalId,
    account: AccountId,
    clearance: &fstp_access::ReadClearance,
) -> Vec<RequestRow> {
    use fstp_access::ReadRule;
    let state = &call.state;
    let mut rows = Vec::new();
    for s in state.core.payments().summaries().filter(|s| s.grant == p) {
        rows.push((s.status, request_row(&state.core, &s, account)));
    }
    // The journal's lock ends before the text store is asked.
    let mut reasons = Vec::new();
    {
        let journal = super::journal(call);
        for (i, (status, row)) in rows.iter_mut().enumerate() {
            for (j, reason) in show_returns(&journal, *status, row) {
                reasons.push((i, j, reason));
            }
        }
    }
    let told = call.caller.via() == Via::Web
        && matches!(clearance.rule(), ReadRule::Team | ReadRule::FormerTeam);
    if told {
        for (i, j, r) in reasons {
            let reason = outcome_reason(call, r, clearance).await;
            if let Some(d) = rows
                .get_mut(i)
                .and_then(|(_, row)| row.deliverables.get_mut(j))
            {
                d.reason_failed = reason.is_err();
                d.reason = reason.unwrap_or_default();
            }
        }
    }
    rows.into_iter().map(|(_, row)| row).collect()
}

/// Shows on each milestone of `row` the return the journal kept, and gives
/// the reason of each with the milestone's place in the row. The caller
/// decides who reads a reason.
pub(super) fn show_returns(
    journal: &crate::journal::Journal,
    status: RequestStatus,
    row: &mut RequestRow,
) -> Vec<(usize, fstp_domain::id::TextRef)> {
    let mut reasons = Vec::new();
    for (j, d) in row.deliverables.iter_mut().enumerate() {
        let back = journal.deliverable_return(row.request, d.milestone);
        d.status = shown_outcome(d.status, status, back);
        if let Ok(Some(back)) = back {
            reasons.push((j, back.reason()));
        }
    }
    reasons
}

/// The outcome a milestone's row shows: `shown`, as the domain holds it,
/// or the return the journal kept. The domain keeps a return as the
/// request's own status only. So when the journal may have dropped it, a
/// request that can have been returned shows `unknown` and not `open`.
fn shown_outcome(
    shown: &'static str,
    request: RequestStatus,
    back: Result<Option<crate::journal::DeliverableReturn>, crate::journal::Unknown>,
) -> &'static str {
    use crate::journal::{DeliverableReturn, Unknown};
    match back {
        Ok(Some(DeliverableReturn::ChangesRequested(_))) => "changes_requested",
        Ok(Some(DeliverableReturn::Rejected(_))) => "rejected",
        Ok(None) => shown,
        Err(Unknown)
            if shown == "open"
                && matches!(
                    request,
                    RequestStatus::ChangesRequested
                        | RequestStatus::Withdrawn
                        | RequestStatus::Closed
                ) =>
        {
            "unknown"
        }
        Err(Unknown) => shown,
    }
}

/// The reason behind `r`, read from the text store under the team's own
/// `clearance`, so it survives a restart and ends with its erasure
/// (ADR-007). The process's copy is never asked. An erased text is
/// `None`. A store that cannot open the text now is an error the reader
/// can retry, and so is a text whose digest is not the recorded one,
/// which is never shown.
async fn outcome_reason<P: Seams>(
    call: &Call<'_, P>,
    r: fstp_domain::id::TextRef,
    clearance: &fstp_access::ReadClearance,
) -> Result<Option<String>, PortError> {
    use crate::port::TextStore as _;
    let bytes = match call
        .ports
        .texts()
        .get(crate::port::TextRef(r.id().raw()), clearance)
        .await
    {
        Ok(bytes) => bytes,
        Err(PortError::Refused) => return Ok(None),
        Err(PortError::Unavailable) => return Err(PortError::Unavailable),
    };
    String::from_utf8(bytes)
        .ok()
        .filter(|t| forms::text_digest(t) == r.digest())
        .map(Some)
        .ok_or(PortError::Unavailable)
}

/// The caller's own payment work: line review on grants with an active
/// reviewer assignment, approval and confirmation as finance approver,
/// and release as payment releaser, each in the grant's programme.
fn queue(state: &EngineState, account: AccountId, now: Timestamp) -> Vec<QueueRow> {
    let reviews: Vec<ProposalId> = state
        .core
        .review()
        .assignments()
        .map(|(_, a)| a)
        .filter(|a| {
            a.reviewer == account
                && a.kind == AssignmentKind::Reviewer
                && a.status == AssignmentStatus::Active
        })
        .map(|a| a.proposal)
        .collect();
    let payments = state.core.payments();
    let mut out = Vec::new();
    for s in state.core.payments().summaries() {
        let programme = programme_of(state, s.grant);
        let task = match s.status {
            RequestStatus::UnderReview if reviews.contains(&s.grant) => Some("review"),
            // R-PR-13: an accepted request stays with its reviewers while the
            // deliverables of a milestone wait for their own outcome (P-80). I-98, SoD-19: it
            // reaches finance once they are accepted, but not a finance
            // approver who accepted some of them.
            RequestStatus::Accepted
                if reviews.contains(&s.grant)
                    && fstp_domain::payment::deliverables_wait_for(
                        &state.core,
                        s.request,
                        account,
                    ) =>
            {
                Some("review")
            }
            // R-PR-14, I-99, SoD-20: then the coordinator accepts the
            // milestones, unless they decided a line or deliverable of it or
            // have a conflict on the proposal (I-03).
            RequestStatus::Accepted
                if holds(state, account, Role::FstpCoordinator, programme, now)
                    && fstp_domain::payment::milestones_waiting(&state.core, s.request)
                    && !payments.decided_by(s.request, account)
                    && !state.core.review().conflict_fact(account, s.grant) =>
            {
                Some("accept")
            }
            RequestStatus::Accepted
                if holds(state, account, Role::FinanceApprover, programme, now)
                    && fstp_domain::payment::deliverables_ready(&state.core, s.request)
                    && payments
                        .milestone_acceptor(s.request)
                        .is_some_and(|c| c != account)
                    && !payments.deliverable_acceptors(s.request).contains(&account) =>
            {
                Some("approve")
            }
            RequestStatus::PaymentApproved
                if holds(state, account, Role::PaymentReleaser, programme, now)
                    && payments.milestone_acceptor(s.request) != Some(account)
                    && !payments.deliverable_acceptors(s.request).contains(&account) =>
            {
                Some("release")
            }
            RequestStatus::Released
                if holds(state, account, Role::FinanceApprover, programme, now) =>
            {
                Some("confirm")
            }
            _ => None,
        };
        if let Some(task) = task {
            out.push(QueueRow {
                task,
                request: request_row(&state.core, &s, account),
            });
        }
    }
    out
}

/// `report.list`: the programme manager and the auditor through
/// `authorize_read`, and a Financial signatory of the tenant fold, who
/// approves (R-RP-03, Q3).
pub(super) async fn list_reports<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
) -> Result<OpResult, ApiError> {
    let programme = forms::id_param(&op.request, "programme")
        .map(ProgrammeId::from_raw)
        .ok_or_else(|| call.refuse(bad()))?;
    let account = call.account();
    let signatory =
        account.is_some_and(|a| fstp_engine::report::financial_signatory(&call.state, a));
    if !signatory {
        let rop = ReadOp {
            kind: ReadKind::ListReports,
            target: ReadTarget::Programme(programme),
        };
        if let Err(d) = fstp_access::authorize_read(&rop, &call.caller.p, &call.state, call.now) {
            return Err(call.refuse(super::read_denied(d.rule())));
        }
    }
    let state = &call.state;
    let rows = state
        .reports
        .reports()
        .filter(|(_, r)| match r.scope {
            fstp_report::Scope::Programme(p) => p == programme,
            fstp_report::Scope::Call(c) => forms::programme_of_call(state, c) == Some(programme),
        })
        .map(|(id, r)| ReportRow {
            report: id.raw(),
            kind: r.kind.name(),
            call: match r.scope {
                fstp_report::Scope::Call(c) => Some(c),
                fstp_report::Scope::Programme(_) => None,
            },
            programme: match r.scope {
                fstp_report::Scope::Programme(p) => Some(p),
                fstp_report::Scope::Call(_) => None,
            },
            document: crate::action::hex(&r.document.bytes()),
            template: r.template.clone(),
            generated_by_me: account == Some(r.generator),
            approved: r.approver.is_some(),
        })
        .collect();
    call.accept(ReadModel::Grant(GrantModel::Reports(rows)))
}

/// `programme.funder_profile.view` (M9 finish, R-RP-01, M9 design 2.2):
/// the shipped funder profile that the programme's head P-53 pins, with
/// its outputs and visibility element keys. The readers are every
/// Drafting, Judging and Operations role of the programme through
/// `authorize_read` (Daniel, 2026-11-15 late), and the tenant-fold
/// Financial and Legal signatories beside it (NOTE 5). A P-53 that names no shipped profile answers `null`.
pub(super) async fn funder_profile<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
) -> Result<OpResult, ApiError> {
    let programme = forms::id_param(&op.request, "programme")
        .map(ProgrammeId::from_raw)
        .ok_or_else(|| call.refuse(bad()))?;
    let signatory = call
        .account()
        .is_some_and(|a| fstp_engine::report::tenant_signatory(&call.state, a));
    if !signatory {
        let rop = ReadOp {
            kind: ReadKind::GetFunderProfile,
            target: ReadTarget::Programme(programme),
        };
        if let Err(d) = fstp_access::authorize_read(&rop, &call.caller.p, &call.state, call.now) {
            return Err(call.refuse(super::read_denied(d.rule())));
        }
    }
    let p53 =
        fstp_engine::report::pinned_p53(&call.state, fstp_report::Scope::Programme(programme))
            .ok_or_else(|| call.refuse(not_found()))?;
    let view = crate::tenant::profile_for_p53(&call.state, p53.0.as_str())
        .ok()
        .map(|p| crate::grant::FunderProfileView {
            id: p.id().to_owned(),
            version: p.version(),
            digest: crate::action::hex(&p.digest().bytes()),
            outputs: p.outputs().iter().map(|o| o.kind().name()).collect(),
            visibility_elements: p
                .visibility_elements()
                .iter()
                .map(|e| e.key().to_owned())
                .collect(),
        });
    // P-57 (Daniel, 2026-11-15 late): the reporting periods the periodic
    // data is generated for.
    let periods = fstp_domain::reporting::reporting_periods(&call.state.core, programme);
    call.accept(ReadModel::Grant(GrantModel::FunderProfile(
        programme, view, periods,
    )))
}

/// `report.programmes` (lane m5/report-programmes, R-RP-03): the
/// programmes whose `report.list` admits the caller, by id. A Financial
/// signatory of the tenant fold reads the reports of every programme, so
/// it lists each programme of the state. Any other caller passes
/// `authorize_read` of this read first, a programme manager or an auditor
/// of some programme, and then lists only the programmes whose
/// `report.list` admits it. An applicant or a reviewer is refused
/// (R-AC-01). The list never widens `report.list`.
pub(super) async fn report_programmes<P: Seams>(call: &Call<'_, P>) -> Result<OpResult, ApiError> {
    let account = call.account();
    let signatory =
        account.is_some_and(|a| fstp_engine::report::financial_signatory(&call.state, a));
    if !signatory {
        let rop = ReadOp {
            kind: ReadKind::ListReportProgrammes,
            target: ReadTarget::None,
        };
        if let Err(d) = fstp_access::authorize_read(&rop, &call.caller.p, &call.state, call.now) {
            return Err(call.refuse(super::read_denied(d.rule())));
        }
    }
    let rows = super::creator_ops::programmes(&call.state)
        .into_iter()
        .filter(|p| {
            signatory
                || fstp_access::authorize_read(
                    &ReadOp {
                        kind: ReadKind::ListReports,
                        target: ReadTarget::Programme(*p),
                    },
                    &call.caller.p,
                    &call.state,
                    call.now,
                )
                .is_ok()
        })
        .collect();
    call.accept(ReadModel::Grant(GrantModel::ReportProgrammes(rows)))
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Decides and appends one engine command of the caller, as the core
/// command path does: the dry run with its vault answers, then the
/// execution with this call's digest.
async fn execute<P: Seams>(
    call: &Call<'_, P>,
    account: AccountId,
    cmd: Command,
) -> Result<Seq, ApiError> {
    let command_id = fstp_domain::id::CommandId::from_bytes(call.draw()?.to_be_bytes());
    let ctx = call.ctx(account, &cmd, call.caller.via(), command_id);
    dry_run(call, account, &cmd, ctx).await?;
    let meta = ExecMeta {
        via: call.caller.via(),
        session: call.caller.session,
        agent: call.caller.agent,
        op: OpName(call.spec.name),
        request: call.digest,
        step_up: None,
        pending: None,
        second_tenant_admin: None,
    };
    call.ports
        .engine()
        .execute(cmd, ctx, meta)
        .await
        .map_err(exec_failed)
}

fn done(seq: Seq, body: ReadModel) -> OpResult {
    OpResult::Done {
        body,
        seq: Some(seq),
    }
}

fn str_member<'a>(op: &'a Op, name: &str) -> Result<&'a str, ApiError> {
    op.request
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= forms::TEXT_LIMIT)
        .ok_or_else(bad)
}

fn contract_param(call_state: &EngineState, op: &Op) -> Result<(ContractId, ProposalId), ApiError> {
    let id = forms::id_param(&op.request, "contract")
        .map(ContractId::from_raw)
        .ok_or_else(bad)?;
    // Issue 6 L18: an unknown id and a known contract the caller may not
    // act on get the one refusal (`actor`), as an unknown proposal does
    // (`actor_first` in `dispatch.rs`), so the answer reveals no contract.
    // Each caller checks the actor rule right after this, before any input
    // rule.
    let c = call_state.contracts.contract(id).ok_or_else(actor)?;
    Ok((id, c.proposal()))
}

/// One M5 operation that is not a core command.
pub(super) async fn command<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    kind: GrantKind,
) -> Result<OpResult, ApiError> {
    let Some(account) = call.account() else {
        return Err(call.refuse(ApiError::refused(ErrorCode::Unauthenticated, "actor")));
    };
    let result = match kind {
        GrantKind::ContractDraft => draft(call, op, account).await,
        GrantKind::ContractProposeChange => propose_change(call, op, account).await,
        GrantKind::ContractDecideChange => decide_change(call, op, account).await,
        GrantKind::ContractSend => send(call, op, account).await,
        GrantKind::ContractSign => sign(call, op, account).await,
        GrantKind::ContractApproveAdvanced => approve_advanced(call, op, account).await,
        GrantKind::ContractDecline => decline(call, op, account).await,
        GrantKind::ReportGenerate => generate(call, op, account).await,
        GrantKind::ReportApprove => approve_report(call, op, account).await,
        GrantKind::BankDetails
        | GrantKind::BankVerify
        | GrantKind::BankDispute
        | GrantKind::BankView
        | GrantKind::HardshipEvidence
        | GrantKind::HardshipVerify => return ticket(call, op, account, kind).await,
    };
    result.map_err(|e| call.refuse(e))
}

/// The currency the agreement and the open call package show.
const AGREEMENT_CURRENCY: &str = "EUR";

/// The refusal of terms whose frozen template has no usable text.
fn template_refused() -> ApiError {
    ApiError::refused(ErrorCode::Refused, "R-CT-01")
}

/// The terms of version `version` of a contract for proposal `p`, from
/// the template its original call froze (R-CT-01, ADR-039). An amendment
/// uses the same template as the first version.
fn base_terms(
    state: &EngineState,
    p: ProposalId,
    version: u32,
    parties: &[Party],
) -> Result<ContractTerms, ApiError> {
    let template =
        fstp_domain::contract_template::of_proposal(&state.core, p).ok_or_else(template_refused)?;
    let money = state.core.money();
    let amount = money
        .determined(p)
        .map(|(_, a)| a.amount().to_string())
        .unwrap_or_default();
    let plan = money
        .determined(p)
        .map(|(plan, _)| plan.raw().to_string())
        .unwrap_or_default();
    let blocks = fstp_contract::agreement_blocks(
        template,
        &fstp_contract::AgreementValues {
            proposal: &p.raw().to_string(),
            currency: AGREEMENT_CURRENCY,
            amount: &amount,
            plan: &plan,
        },
    )
    .map_err(|_| template_refused())?;
    Ok(ContractTerms {
        template,
        title: format!(
            "Sub-grant agreement for proposal {}, version {version}",
            p.raw()
        ),
        blocks,
        parties: parties
            .iter()
            .map(|x| (x.field.clone(), party_label(x.role).to_owned()))
            .collect(),
        letterhead: fstp_pdf::Letterhead::default(),
    })
}

/// The visible label of a party role on the contract and its preview.
pub(super) fn party_label(role: PartyRole) -> &'static str {
    match role {
        PartyRole::Lead => "Lead applicant",
        PartyRole::TeamMember => "Team member",
        PartyRole::Guardian => "Guardian",
        PartyRole::Signatory => "Contract signatory",
    }
}

fn render_digest(terms: &ContractTerms) -> Result<(Vec<u8>, Digest), ApiError> {
    fstp_contract::render::render_with_digest(terms)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "R-CT-01"))
}

/// `contract.draft`: version 1, or the next version after a sent one.
async fn draft<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let state = &call.state;
    let p = forms::id_param(&op.request, "proposal")
        .map(ProposalId::from_raw)
        .ok_or_else(bad)?;
    let programme = programme_of(state, p);
    if !holds(state, account, Role::ProgrammeManager, programme, call.now) {
        return Err(actor());
    }
    let programme = programme.ok_or_else(not_found)?;
    let (plan, _) = state.core.money().determined(p).ok_or_else(wrong_state)?;
    let determination = state
        .core
        .money()
        .determination(p)
        .ok_or_else(wrong_state)?;
    let lead = receiving(state, p, Role::Applicant, call.now)
        .into_iter()
        .next()
        .ok_or_else(wrong_state)?;
    let signatory = first_holder(state, Role::ContractSignatory, programme, call.now)
        .ok_or_else(wrong_state)?;
    let mut parties = vec![Party::new("lead", PartyRole::Lead, lead)];
    // R-CT-02: the guardian of a minor-flagged proposal signs too.
    let minor = fstp_domain::view::proposal_minor_flagged(&state.core, p);
    if let Some(g) = receiving(state, p, Role::Guardian, call.now)
        .into_iter()
        .next()
        .filter(|_| minor)
    {
        parties.push(Party::new("guardian", PartyRole::Guardian, g));
    }
    parties.push(Party::new("signatory", PartyRole::Signatory, signatory));
    let (contract, version) = match contract_of(state, p) {
        Some((id, c)) if !c.terminated() => {
            (id, c.latest().map_or(1, |v| v.number.saturating_add(1)))
        }
        _ => (ContractId::from_raw(call.draw()?), 1),
    };
    let mut terms = base_terms(state, p, version, &parties)?;
    // ADR-030: the logos of the tenant and the programme, captured now,
    // so revision 0 renders what the draft digest names.
    terms.letterhead = super::brand::letterhead(call.ports, state, Some(programme)).await;
    let (_, base) = render_digest(&terms)?;
    let cmd = ContractCommand::Draft {
        contract,
        proposal: p,
        version,
        template: u32::from(terms.template.version()),
        plan,
        determination,
        parties,
        base,
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    lock(&call.st.grant)
        .terms
        .insert((contract, version), terms);
    Ok(done(
        seq,
        ReadModel::Created(vec![("contract", contract.raw())]),
    ))
}

/// The side of the caller on contract `c` of proposal `p`: the lead for
/// the grantee, a programme manager for the operator.
fn side_of<P: Seams>(call: &Call<'_, P>, p: ProposalId, account: AccountId) -> Option<Side> {
    if receiving(&call.state, p, Role::Applicant, call.now).contains(&account) {
        return Some(Side::Grantee);
    }
    holds(
        &call.state,
        account,
        Role::ProgrammeManager,
        programme_of(&call.state, p),
        call.now,
    )
    .then_some(Side::Operator)
}

fn latest_version(state: &EngineState, contract: ContractId) -> Result<u32, ApiError> {
    state
        .contracts
        .contract(contract)
        .and_then(fstp_contract::Contract::latest)
        .map(|v| v.number)
        .ok_or_else(not_found)
}

/// `contract.propose_change` (R-CT-04).
async fn propose_change<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, p) = contract_param(&call.state, op)?;
    let proposer = side_of(call, p, account).ok_or_else(actor)?;
    let clause = op
        .request
        .get("clause")
        .and_then(Value::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(bad)?;
    let text = str_member(op, "text")?.to_owned();
    let version = latest_version(&call.state, contract)?;
    let cmd = ContractCommand::ProposeChange {
        contract,
        version,
        clause,
        diff: fstp_contract::digest::sha256(text.as_bytes()),
        proposer,
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    lock(&call.st.grant)
        .changes
        .insert((contract, version, clause), Change { text, proposer });
    Ok(done(seq, ReadModel::Accepted))
}

/// `contract.decide_change` by the other side (R-CT-04).
async fn decide_change<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, p) = contract_param(&call.state, op)?;
    let side = side_of(call, p, account).ok_or_else(actor)?;
    let clause = forms::id_param(&op.request, "clause")
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(bad)?;
    let accept = op
        .request
        .get("accept")
        .and_then(Value::as_bool)
        .ok_or_else(bad)?;
    let version = latest_version(&call.state, contract)?;
    let (change, terms) = {
        let mem = lock(&call.st.grant);
        (
            mem.changes.get(&(contract, version, clause)).cloned(),
            mem.terms.get(&(contract, version)).cloned(),
        )
    };
    let change = change.ok_or_else(not_found)?;
    if change.proposer == side {
        return Err(actor());
    }
    let new_terms = if accept {
        let mut t = terms.ok_or_else(|| ApiError::refused(ErrorCode::Unavailable, "R-CT-01"))?;
        t.blocks.push(TermsBlock::Clause(format!(
            "Agreed change to clause {clause}: {}",
            change.text
        )));
        Some(t)
    } else {
        None
    };
    let base = match &new_terms {
        Some(t) => Some(render_digest(t)?.1),
        None => None,
    };
    let cmd = ContractCommand::DecideChange {
        contract,
        version,
        clause,
        accept,
        base,
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    let mut mem = lock(&call.st.grant);
    mem.changes.remove(&(contract, version, clause));
    if let Some(t) = new_terms {
        mem.terms.insert((contract, version), t);
    }
    Ok(done(seq, ReadModel::Accepted))
}

/// `contract.send`: renders revision 0 and freezes the version.
async fn send<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, p) = contract_param(&call.state, op)?;
    if !holds(
        &call.state,
        account,
        Role::ProgrammeManager,
        programme_of(&call.state, p),
        call.now,
    ) {
        return Err(actor());
    }
    let version = latest_version(&call.state, contract)?;
    let terms = lock(&call.st.grant)
        .terms
        .get(&(contract, version))
        .cloned()
        .ok_or_else(|| ApiError::refused(ErrorCode::Unavailable, "R-CT-01"))?;
    let (bytes, revision0) = render_digest(&terms)?;
    lock(&call.st.grant)
        .blobs
        .put(BlobKind::ContractRevision, &bytes)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-30"))?;
    let cmd = ContractCommand::Send {
        contract,
        version,
        revision0,
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    Ok(done(seq, ReadModel::Accepted))
}

fn route_of(s: &str) -> Option<Route> {
    match s {
        "wallet_qes" => Some(Route::WalletQes),
        "qtsp_remote_qes" => Some(Route::QtspRemoteQes),
        "advanced" => Some(Route::Advanced),
        _ => None,
    }
}

/// Whether `account` is a lead who still has to sign the open version
/// `v`, and so makes the applicant declaration (`contracts.md`
/// Declaration at signature).
fn lead_must_declare(v: &fstp_contract::Version, account: AccountId) -> bool {
    matches!(
        v.state(),
        VersionState::Sent | VersionState::SignedByGrantee
    ) && v
        .parties()
        .iter()
        .any(|x| x.account == account && x.role.declares() && !v.signed(&x.field))
}

/// The applicant declaration of a `contract.sign` request
/// (`contracts.md` Declaration at signature). The request member
/// `declaration` is `{"version": n, "wording": w}`: the version whose
/// terms the lead read when confirming, and the version of the
/// declaration text that `contract.view` sent (R-SB-05). A party that
/// declares must send it for the version being signed; any other party
/// must not send it.
fn signature_declaration(
    op: &Op,
    contract: ContractId,
    v: &fstp_contract::Version,
    role: PartyRole,
) -> Result<Option<SignatureDeclaration>, ApiError> {
    let confirmed = match op.request.get("declaration") {
        None | Some(Value::Null) => None,
        Some(d) => {
            let number = |k| {
                d.get(k)
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(bad)
            };
            Some((number("version")?, DeclarationWording(number("wording")?)))
        }
    };
    match (role.declares(), confirmed) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(bad()),
        (true, None) => Err(ApiError::refused(ErrorCode::Refused, "declaration")),
        // The lead confirmed for other terms: the page is stale.
        // The same holds for another wording than `contract.view` sends,
        // the only one a new declaration may name (ADR-036 section 10).
        (true, Some((n, w))) if n != v.number || w != DeclarationWording::CURRENT => {
            Err(ApiError::refused(ErrorCode::Refused, "declaration"))
        }
        (true, Some((version, wording))) => Ok(Some(SignatureDeclaration {
            contract,
            version,
            revision0: *v.revisions().first().ok_or_else(wrong_state)?,
            wording,
        })),
    }
}

/// `contract.sign`: the caller's own field of the latest version, through
/// the signature port (I-30, M5 design section 3.1 steps 4 to 8).
async fn sign<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, _) = contract_param(&call.state, op)?;
    let c = call
        .state
        .contracts
        .contract(contract)
        .ok_or_else(not_found)?;
    let v = c.latest().ok_or_else(not_found)?;
    let me = v
        .parties()
        .iter()
        .find(|x| x.account == account)
        .ok_or_else(actor)?;
    let party = me.field.clone();
    // The input rule comes after the actor rule (issue 6 L18).
    let route = str_member(op, "route")
        .ok()
        .and_then(route_of)
        .ok_or_else(bad)?;
    let base_digest = *v.revisions().last().ok_or_else(wrong_state)?;
    let version = v.number;
    // The declaration is checked before the signature port runs, so no
    // signature is created for a lead who did not confirm it.
    let declaration = signature_declaration(op, contract, v, me.role)?;
    let Some(signing) = call.st.signing.clone() else {
        // 12.1 Q2: no production adapter yet, and nothing falls back.
        return Err(ApiError::refused(ErrorCode::Unavailable, "signature_port"));
    };
    let base = lock(&call.st.grant)
        .blobs
        .get(&base_digest)
        .map_err(|_| ApiError::refused(ErrorCode::Unavailable, "I-30"))?;
    let increment =
        fstp_pdf::prepare_increment(&base, &party, CONTENTS_CAPACITY).map_err(|_| wrong_state())?;
    let at = call.now.micros().div_euclid(1_000_000);
    let signer = SignerRef {
        subject: format!("account {}", account.raw()),
    };
    let signed = fstp_contract::sign_increment(
        &base,
        &increment,
        &party,
        route,
        &signer,
        at,
        signing.port.as_ref(),
        signing.trust.as_ref(),
    )
    .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-30"))?;
    lock(&call.st.grant)
        .blobs
        .put(BlobKind::ContractRevision, &signed.revision)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-30"))?;
    let cmd = ContractCommand::ApplySignature {
        contract,
        version,
        party,
        route,
        base_revision: base_digest,
        revision: signed.revision_digest,
        signer_certificate: signed.signer_certificate,
        report: signed.report_digest,
        declaration,
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    Ok(done(seq, ReadModel::Accepted))
}

/// `contract.approve_advanced` (P-30 step 3): a programme manager, with
/// a reason.
async fn approve_advanced<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, p) = contract_param(&call.state, op)?;
    if !holds(
        &call.state,
        account,
        Role::ProgrammeManager,
        programme_of(&call.state, p),
        call.now,
    ) {
        return Err(actor());
    }
    let party = str_member(op, "party")?.to_owned();
    let reason = str_member(op, "reason")?;
    let version = latest_version(&call.state, contract)?;
    let cmd = ContractCommand::ApproveAdvanced {
        contract,
        version,
        party,
        reason: fstp_contract::digest::sha256(reason.as_bytes()),
    };
    let seq = execute(call, account, Command::Contract(cmd)).await?;
    Ok(done(seq, ReadModel::Accepted))
}

/// `contract.decline` (reading 5, R-NG-04): before any signature, the
/// lead withdraws, and the contract ends with its unsigned draft sealed
/// and kept. Interim: the two records are two entries, the contract's
/// first.
async fn decline<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let (contract, p) = contract_param(&call.state, op)?;
    if !receiving(&call.state, p, Role::Applicant, call.now).contains(&account) {
        return Err(actor());
    }
    let reason = str_member(op, "reason")?;
    let c = call
        .state
        .contracts
        .contract(contract)
        .ok_or_else(not_found)?;
    if c.versions().iter().any(|v| !v.signatures().is_empty()) {
        return Err(wrong_state());
    }
    let version = c.latest().map(|v| v.number).ok_or_else(not_found)?;
    let terms = lock(&call.st.grant)
        .terms
        .get(&(contract, version))
        .cloned()
        .ok_or_else(|| ApiError::refused(ErrorCode::Unavailable, "R-CT-01"))?;
    let (bytes, _) = render_digest(&terms)?;
    let sealed = lock(&call.st.grant)
        .blobs
        .put(BlobKind::SealedDraft, &bytes)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-30"))?;
    let cmd = ContractCommand::Terminate {
        contract,
        reason: fstp_contract::digest::sha256(reason.as_bytes()),
        sealed_draft: Some(sealed),
    };
    let _ = execute(call, account, Command::Contract(cmd)).await?;
    let seq = execute(
        call,
        account,
        Command::Core(fstp_domain::Command::Withdraw { proposal: p }),
    )
    .await?;
    Ok(done(seq, ReadModel::Accepted))
}

/// The core ledger of this cell as a report snapshot (R-RP-01).
fn snapshot<P: Seams>(call: &Call<'_, P>) -> Result<fstp_report::Snapshot, ApiError> {
    let entries = call
        .ports
        .engine()
        .ledger()
        .ok_or_else(|| ApiError::refused(ErrorCode::Unavailable, "R-RP-01"))?;
    let core = entries
        .into_iter()
        .filter_map(|e| match e.record {
            fstp_engine::Record::Core(r) => Some(fstp_report::Entry {
                seq: e.seq,
                at: Timestamp::from_micros(e.at),
                record: r,
            }),
            _ => None,
        })
        .collect();
    fstp_report::Snapshot::new(core).map_err(|_| ApiError::refused(ErrorCode::Refused, "R-RP-01"))
}

/// `report.generate` (R-RP-04, I-44): one output of the funder profile
/// version P-53 pins for the call or programme, from a snapshot of the
/// core ledger. A P-53 value that names no shipped profile refuses with
/// P-53. A mismatch fails
/// generation with I-44. The open call package takes the stored Guide of
/// the call from the ledger state (R-RP-04, I-48, I-53).
async fn generate<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let programme = forms::id_param(&op.request, "programme")
        .map(ProgrammeId::from_raw)
        .ok_or_else(bad)?;
    if !holds(
        &call.state,
        account,
        Role::ProgrammeManager,
        Some(programme),
        call.now,
    ) {
        return Err(actor());
    }
    let kind = str_member(op, "kind")
        .ok()
        .and_then(fstp_report::ReportKind::from_name)
        .ok_or_else(bad)?;
    let call_id = || {
        forms::id_param(&op.request, "call")
            .map(CallId::from_raw)
            .filter(|c| forms::programme_of_call(&call.state, *c) == Some(programme))
            .ok_or_else(not_found)
    };
    let snap = snapshot(call)?;
    let identifier;
    let periods;
    let parts;
    let package;
    let request = match kind {
        fstp_report::ReportKind::CallPublicationRecord => {
            let c = call_id()?;
            identifier = format!("FSTP-CALL-{}", c.raw());
            fstp_report::Request::CallPublicationRecord {
                call: c,
                identifier: &identifier,
            }
        }
        fstp_report::ReportKind::AuditFile => fstp_report::Request::AuditFile { call: call_id()? },
        fstp_report::ReportKind::DeliverableDraft => {
            fstp_report::Request::DeliverableDraft { call: call_id()? }
        }
        // P-57 (Daniel, 2026-11-15 late): the request names a reporting
        // period of the programme's P-57 by its number. A number P-57
        // does not hold is refused under P-57.
        fstp_report::ReportKind::PeriodicReportingData => {
            let n = str_member(op, "period")
                .ok()
                .and_then(forms::canonical_id)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(bad)?;
            let p = fstp_domain::reporting::reporting_periods(&call.state.core, programme)
                .into_iter()
                .find(|r| r.index == n)
                .ok_or_else(|| ApiError::refused(ErrorCode::Refused, "P-57"))?;
            periods = [fstp_report::Period {
                start: p.start,
                end: p.end,
            }];
            fstp_report::Request::PeriodicReportingData {
                programme,
                periods: &periods,
            }
        }
        fstp_report::ReportKind::OpenCallPackage => {
            let c = call_id()?;
            parts = package_parts(&call.state, c)?;
            package = fstp_report::PackageInputs {
                guide: parts.guide.as_bytes(),
                proposal_form: &parts.proposal_form,
                contract_template: &parts.contract_template,
                data_protection: &parts.data_protection,
                privacy_statement_url: &parts.privacy_url,
            };
            fstp_report::Request::OpenCallPackage {
                call: c,
                package: &package,
            }
        }
    };
    // R-RP-01, P-53: the profile version the call or programme pins.
    let scope = match request {
        fstp_report::Request::PeriodicReportingData { programme, .. } => {
            fstp_report::Scope::Programme(programme)
        }
        fstp_report::Request::CallPublicationRecord { call: c, .. }
        | fstp_report::Request::OpenCallPackage { call: c, .. }
        | fstp_report::Request::AuditFile { call: c }
        | fstp_report::Request::DeliverableDraft { call: c } => fstp_report::Scope::Call(c),
    };
    let profile = fstp_engine::report::pinned_p53(&call.state, scope)
        .ok_or_else(not_found)
        .and_then(|p| {
            crate::tenant::profile_for_p53(&call.state, p.0.as_str())
                .map_err(|_| ApiError::refused(ErrorCode::Refused, "P-53"))
        })?;
    let output = fstp_report::generate(&snap, &profile, &request).map_err(|e| match e {
        fstp_report::ReportError::Reconciliation(_) => {
            ApiError::refused(ErrorCode::Refused, "I-44")
        }
        fstp_report::ReportError::UnknownCall => not_found(),
        _ => ApiError::refused(ErrorCode::Refused, "R-RP-04"),
    })?;
    lock(&call.st.grant)
        .blobs
        .put(BlobKind::Report, &output.bytes)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-30"))?;
    let report = fstp_report::ReportId::from_raw(call.draw()?);
    let record = fstp_report::generated(report, &output, account);
    let seq = execute(call, account, Command::Report(record)).await?;
    Ok(done(
        seq,
        ReadModel::Created(vec![("report", report.raw())]),
    ))
}

/// The parts of the open call package, owned (R-RP-04, I-48).
struct PackageParts {
    guide: String,
    proposal_form: Vec<fstp_pdf::Block>,
    contract_template: Vec<fstp_pdf::Block>,
    data_protection: Vec<fstp_pdf::Block>,
    privacy_url: String,
}

fn para(text: impl Into<String>) -> fstp_pdf::Block {
    fstp_pdf::Block {
        kind: fstp_pdf::BlockKind::Paragraph,
        text: text.into(),
    }
}

/// The stored Guide of `call` with the parts the package adds. The data
/// protection notice and the privacy statement address are the ones the
/// Guide stored at publication (R-GA-01, I-53). The proposal form and the
/// contract template are the ones the contract draft uses, the template at
/// the version this call froze (P-29).
fn package_parts(state: &EngineState, call: CallId) -> Result<PackageParts, ApiError> {
    let stored = fstp_domain::programme::stored_guide(&state.core, call).ok_or_else(not_found)?;
    let canonical = stored.canonical().to_owned();
    let content = fstp_report::read_canonical(canonical.as_bytes())
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "R-RP-04"))?;
    let privacy_url = content
        .value("funder.privacy_statement_url")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let summary = content.value("gdpr.notice_summary").unwrap_or_default();
    Ok(PackageParts {
        guide: canonical,
        proposal_form: vec![para(
            "Proposal form: title, summary, team, plan and milestones, budget lines.",
        )],
        contract_template: contract_template(
            fstp_domain::contract_template::of_call(&state.core, call)
                .ok_or_else(template_refused)?,
        )?,
        data_protection: vec![para(format!(
            "{summary} Portal Privacy Statement: {privacy_url}"
        ))],
        privacy_url,
    })
}

/// The agreement on `template` as the open call package shows it: the
/// blocks the contract PDF renders, with a marker for each value only a grant sets
/// (R-RP-04, R-CT-01).
fn contract_template(template: ContractTemplate) -> Result<Vec<fstp_pdf::Block>, ApiError> {
    let blocks = fstp_contract::agreement_blocks(
        template,
        &fstp_contract::AgreementValues {
            proposal: &per_grant("proposal"),
            currency: AGREEMENT_CURRENCY,
            amount: &per_grant("granted amount"),
            plan: &per_grant("agreed plan version"),
        },
    )
    .map_err(|_| template_refused())?;
    Ok(blocks
        .into_iter()
        .map(|b| match b {
            // Under the package's own "Contract template" heading.
            TermsBlock::Heading(text) => fstp_pdf::Block {
                kind: fstp_pdf::BlockKind::Heading2,
                text,
            },
            TermsBlock::Clause(text) | TermsBlock::Slot(_, text) => para(text),
        })
        .collect())
}

/// `report.approve`: a Financial signatory who did not generate the
/// document (R-RP-03, Q3). The engine decides it.
async fn approve_report<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
) -> Result<OpResult, ApiError> {
    let report = forms::id_param(&op.request, "report")
        .map(fstp_report::ReportId::from_raw)
        .ok_or_else(bad)?;
    let cmd = Command::Report(fstp_report::ReportRecord::Approved {
        report,
        approver: account,
    });
    let seq = execute(call, account, cmd).await?;
    Ok(done(seq, ReadModel::Accepted))
}

/// The vault ticket operations: the caller's relation to the grant, a
/// step-up for the high-risk ones (I-78), then the vault origin page.
async fn ticket<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
    kind: GrantKind,
) -> Result<OpResult, ApiError> {
    let state = &call.state;
    // The state guards run after the step-up, as the domain guards of a
    // high-risk command do (I-78).
    let in_state;
    let purpose = if kind == GrantKind::BankView {
        let r = forms::id_param(&op.request, "request")
            .map(RequestId::from_raw)
            .ok_or_else(|| call.refuse(bad()))?;
        let grant = state.core.payments().grant_of(r);
        let programme = grant.and_then(|g| programme_of(state, g));
        if !holds(state, account, Role::PaymentReleaser, programme, call.now) {
            return Err(call.refuse(actor()));
        }
        // Reading 6: the releaser of this one released request.
        in_state = state.core.payments().releaser(r) == Some(account);
        VerificationPurpose::BankView(r)
    } else {
        let p = forms::id_param(&op.request, "proposal")
            .map(ProposalId::from_raw)
            .ok_or_else(|| call.refuse(bad()))?;
        let lead = receiving(state, p, Role::Applicant, call.now).contains(&account);
        let finance = holds(
            state,
            account,
            Role::FinanceApprover,
            programme_of(state, p),
            call.now,
        );
        let admitted = match kind {
            GrantKind::BankVerify | GrantKind::HardshipVerify => finance,
            _ => lead,
        };
        if !admitted {
            return Err(call.refuse(actor()));
        }
        let granted = matches!(
            fstp_domain::view::proposal_state(&state.core, p),
            Some(fstp_domain::StateTag::Granted | fstp_domain::StateTag::InExecution)
        );
        in_state = granted;
        match kind {
            GrantKind::BankDetails => VerificationPurpose::BankDetails(p),
            GrantKind::BankVerify => VerificationPurpose::BankVerification(p),
            GrantKind::BankDispute => VerificationPurpose::BankDispute(p),
            GrantKind::HardshipEvidence => VerificationPurpose::HardshipEvidence(p),
            _ => VerificationPurpose::HardshipVerification(p),
        }
    };
    let proof = if call.spec.high_risk {
        match step_up(call, call.digest)
            .await
            .map_err(|e| call.refuse(e))?
        {
            Ok(p) => Some(p),
            Err(ask) => {
                let _ = call.audit(Outcome::Refused("I-78"), None);
                return Ok(ask);
            }
        }
    } else {
        None
    };
    if !in_state {
        return Err(call.refuse(wrong_state()));
    }
    match call
        .ports
        .vault()
        .begin_verification(purpose, account)
        .await
    {
        Ok(VerificationRedirect(to)) => {
            call.accepted(proof)?;
            Ok(OpResult::Done {
                body: ReadModel::Redirect(to),
                seq: None,
            })
        }
        Err(_) => Err(call.refuse(ApiError::refused(ErrorCode::Unavailable, "oracle"))),
    }
}

/// The signature services as `super::State` holds them.
pub(crate) type SharedSigning = Option<Arc<Signing>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{DeliverableReturn, Unknown};

    /// R-RP-04, R-CT-01: the open call package shows the agreement that is
    /// sent for signature, block by block, with markers for the values
    /// only a grant sets. So it holds every clause the agreement must.
    #[test]
    fn r_rp_04_package_contract_template_is_the_agreement() {
        let mut packages = Vec::new();
        for t in ContractTemplate::KNOWN {
            let shown: Vec<String> = contract_template(*t)
                .unwrap()
                .into_iter()
                .map(|b| b.text)
                .collect();
            let agreement: Vec<String> = fstp_contract::agreement_blocks(
                *t,
                &fstp_contract::AgreementValues {
                    proposal: "[proposal: set for each grant]",
                    currency: AGREEMENT_CURRENCY,
                    amount: "[granted amount: set for each grant]",
                    plan: "[agreed plan version: set for each grant]",
                },
            )
            .unwrap()
            .iter()
            .map(|b| b.text().to_owned())
            .collect();
            assert_eq!(shown, agreement, "{t:?}");
            assert!(!packages.contains(&shown), "{t:?} repeats another version");
            packages.push(shown);
        }
    }

    /// R-PR-13: a return the journal may have dropped shows as unknown on
    /// a request that can have been returned, and never as open. A request
    /// still in review cannot have been returned, so it stays open.
    #[test]
    fn r_pr_13_a_return_that_may_be_lost_is_not_shown_as_open() {
        for s in [
            RequestStatus::ChangesRequested,
            RequestStatus::Withdrawn,
            RequestStatus::Closed,
        ] {
            assert_eq!(shown_outcome("open", s, Err(Unknown)), "unknown", "{s:?}");
            assert_eq!(shown_outcome("open", s, Ok(None)), "open", "{s:?}");
            assert_eq!(shown_outcome("rejected", s, Err(Unknown)), "rejected");
        }
        for s in [RequestStatus::UnderReview, RequestStatus::Accepted] {
            assert_eq!(shown_outcome("open", s, Err(Unknown)), "open", "{s:?}");
        }
    }

    /// R-PR-13: a return the journal holds is the outcome shown, also on a
    /// milestone that ended at zero.
    #[test]
    fn r_pr_13_a_kept_return_is_the_outcome_shown() {
        let r = fstp_domain::id::TextRef::new(
            fstp_domain::id::TextId::from_raw(1),
            fstp_domain::id::ContentDigest::from_bytes([0; 32]),
        );
        let s = RequestStatus::ChangesRequested;
        for shown in ["open", "not_required"] {
            let back = Ok(Some(DeliverableReturn::ChangesRequested(r)));
            assert_eq!(shown_outcome(shown, s, back), "changes_requested");
            let back = Ok(Some(DeliverableReturn::Rejected(r)));
            assert_eq!(shown_outcome(shown, s, back), "rejected");
        }
    }
}
