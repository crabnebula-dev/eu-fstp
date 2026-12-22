//! The payments seam (design section 2.12, I-05, SoD-04, SoD-12).
//!
//! Owned by lane L-MONEY (docs/handoff/m2-design.md section 10). The rules
//! come from `SPEC/02-domain/payment-requests.md` (Flow, Line review,
//! States, Rules, the I-05 NOTE, Milestone closure, I-58 to I-60).
//!
//! - [`PaymentState`] keeps every payment request with its kind, lines,
//!   status, passed check snapshots, finance approver and releaser. Since
//!   M5 the checks are recorded facts (`RecordChecks`), so line review
//!   opens on UNDER_REVIEW (I-32, M5 design section 4.2).
//! - [`PaymentChain`] is the typestate of a release. Only
//!   [`PaymentChain::release`] builds a `PaymentChain<Released>`, and it
//!   refuses a releaser who accepted a line of the request or approved it
//!   (I-05, decided 2026-10-25). The only builder of the
//!   [`PaymentReleased`] record outside the decoder takes that chain.
//!
//! Commands this lane decides:
//!
//! - `RequestPayment`, by the lead, on a grant in IN_EXECUTION. Each line
//!   names a milestone of the effective contract version that is not
//!   closed (I-59), and the request keeps paid plus pending within each
//!   milestone amount (I-58). Hardship lines claim milestones too (Q4 A).
//!   A resubmission names the request in CHECKS_FAILED or
//!   CHANGES_REQUESTED it replaces, which the batch withdraws first.
//! - `RecordChecks`, by the System from the checks runner. The submission
//!   run moves SUBMITTED to UNDER_REVIEW or CHECKS_FAILED. A passed
//!   acceptance run on UNDER_REVIEW records its snapshot, and a failed one
//!   returns the request to CHECKS_FAILED (R-PR-02, R-PR-03).
//! - `AcceptLine`, by an assigned reviewer of the grant with a
//!   [`crate::assignment::ReviewerAct`]. A mentor of the lead is refused,
//!   because the vault relates the two (SoD-12, I-54). The approved amount
//!   is at most the requested amount, and a lower one carries a reason
//!   (I-60). Once every line is decided, the request is ACCEPTED with at
//!   least one approved line above zero, and REJECTED otherwise. The
//!   decision that makes it ACCEPTED needs both passed snapshots (I-32).
//! - `RequestPaymentChanges`, by an assigned reviewer, on a request in
//!   UNDER_REVIEW.
//! - `DecideDeliverables`, by an assigned reviewer with a reviewer act, on
//!   a milestone that a line of a request in UNDER_REVIEW or ACCEPTED
//!   claims (R-PR-13, decided 2026-12-16). Each reviewer records one
//!   outcome per milestone of the request. An acceptance needs the passed
//!   acceptance checks (I-32). Changes requested returns the request to
//!   CHANGES_REQUESTED. A rejection is final for that milestone of the
//!   request. The deliverables are accepted once P-80 reviewers accepted
//!   them and none rejected them, and no outcome is recorded after that.
//! - `ApprovePayment`, by an active finance approver, on an ACCEPTED
//!   request. Every milestone with a line approved above zero needs
//!   accepted deliverables (I-98), and the approver accepted none of them
//!   (SoD-19). A hardship request needs the vault's `HardshipEvidenceVerified`.
//! - `ReleasePayment`, by an active payment releaser, on a
//!   PAYMENT_APPROVED request, through the chain above. Released plus this
//!   request stays within the granted amount (I-31), and the vault must
//!   answer `BankReleasable` under P-36 (I-33). Both fail closed.
//! - `ConfirmPaid`, by the payment port or a finance approver, on a
//!   RELEASED request.
//! - `WithdrawPaymentRequest`, by the lead, before release.
//! - `ClosePaymentRequest`, by the programme manager, on a request waiting
//!   in CHECKS_FAILED or CHANGES_REQUESTED (O-51), or on a request in
//!   UNDER_REVIEW or ACCEPTED with rejected deliverables, which can never
//!   be approved (decided 2026-12-16).
//!
//! PAID, REJECTED, WITHDRAWN and CLOSED are terminal. The paid total of a
//! grant is the approved amount of its released lines (I-64).
//!
//! Readings of this lane, reported to Daniel:
//!
//! - The acceptors of I-05 are the assigned reviewers who approved a line
//!   above zero. A reviewer who only rejected lines may release (I-05 NOTE).
//! - Reviewer acts end with the grant, since no reviewer act exists on a
//!   terminal proposal.
//! - `ApprovePayment` and `ReleasePayment` are refused once the grant is
//!   COMPLETED or TERMINATED. The counted sum of a closed grant is its paid
//!   total (I-64), so a later release would raise it above what I-14
//!   checked. Its open requests stay unclaimed under P-67.
//! - P-80 is live, read as a whole JSON number from the
//!   programme's live values when the guard runs, until the coordinator
//!   accepts the milestones. That acceptance judges the quorum of I-98 and
//!   pins its P-80 for the request, since the committee is done. Without a
//!   value the spec default 1 applies. A value that does not read refuses (fail
//!   closed). A value of 0 means no committee review: no
//!   outcome is recorded, and a rejection recorded earlier still blocks.
//!   The deliverable acceptors of SoD-19 are the reviewers who
//!   accepted the deliverables of any milestone of the request.

use std::collections::{BTreeMap, BTreeSet};

use fstp_money::{NonNegAmount, PosAmount};

use crate::assignment::AssignmentKind;
use crate::command::{Actor, Command, Ctx, SystemCause};
use crate::engine::{FoldError, PolicyScope};
use crate::grant::{
    add_opt, at_most, guard, inactive, invalid, record_answer, reused, subject, unknown, vault,
    wrong_state,
};
use crate::id::{
    AccountId, ContentDigest, HardshipEvidenceId, LineId, MilestoneId, ProposalId, RequestId,
    TextRef,
};
use crate::oracle::{Answers, Query};
use crate::policy::SpdxId;
use crate::record::Record;
use crate::refusal::{Refusal, RuleRef};
use crate::roles::Role;
use crate::rules::{ParamId, StateTag};
use crate::state::{State, UsedId};
use crate::time::{Days, Timestamp};

/// One line of a payment request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentLine {
    /// The line.
    pub line: LineId,
    /// The milestone of the same grant it claims against (I-59).
    pub milestone: MilestoneId,
    /// The requested amount.
    pub amount: PosAmount,
    /// The deliverable evidence and report of the line (R-PR-01, P-34).
    pub evidence: LineEvidence,
}

/// The evidence of one line (`payment-requests.md` Flow, P-34). The
/// checks judge it before any line review (I-32, R-PR-02), so the domain
/// keeps it as given. P-65 lets a partial line carry a report alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LineEvidence {
    /// The public location of the deliverables.
    pub location: Option<TextRef>,
    /// The release or commit identifier.
    pub release: Option<TextRef>,
    /// The SPDX licence identifier.
    pub licence: Option<SpdxId>,
    /// The progress or delivery report for the milestone.
    pub report: Option<TextRef>,
}

/// The type of a payment request (`payment-requests.md` Flow, R-PR-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaymentKind {
    /// A claim on milestones of delivered work.
    Milestone,
    /// A hardship contribution. Its lines claim milestones of partly
    /// delivered work, so I-58 and I-31 bound it (M5 design 12.1, Q4).
    /// The evidence stays in the vault, and the request names it only by
    /// this opaque reference. `TODO(legal)`: L-11, Annex 1 reporting.
    Hardship(HardshipEvidenceId),
}

/// The committee outcome on the deliverables of one milestone of a payment
/// request (R-PR-13, `payment-requests.md` Deliverable acceptance).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliverableOutcome {
    /// The deliverables are accepted.
    Accepted,
    /// The request returns to the grantee with the requested changes.
    ChangesRequested(TextRef),
    /// The deliverables are rejected, with the reason. Final for that
    /// milestone of the request.
    Rejected(TextRef),
}

/// Where the committee stands on the deliverables of one milestone of a
/// request, under the P-80 that judges it (R-PR-13, I-98). It names no
/// reviewer. Every variant keeps the actual counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliverableStatus {
    /// Fewer than P-80 acceptances and no rejection yet.
    Open {
        /// The distinct reviewers who accepted so far.
        acceptances: usize,
        /// The acceptances P-80 asks for.
        needed: usize,
    },
    /// At least P-80 acceptances and no rejection.
    Accepted {
        /// The distinct reviewers who accepted.
        acceptances: usize,
        /// The acceptances P-80 asks for.
        needed: usize,
    },
    /// A reviewer rejected them.
    Rejected {
        /// The distinct reviewers who accepted before the rejection.
        acceptances: usize,
        /// The acceptances P-80 asks for.
        needed: usize,
    },
}

/// The phase of a run of the automated checks (I-32, R-PR-03).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckPhase {
    /// At submission. It moves SUBMITTED to UNDER_REVIEW or CHECKS_FAILED.
    Submission,
    /// At acceptance. It must pass before the line decision that makes the
    /// request ACCEPTED.
    Acceptance,
}

/// One automated check (`payment-requests.md` Automated checks).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckKind {
    /// The deliverable location is publicly reachable without authentication.
    PublicLocation,
    /// The detected licence is in P-26.
    Licence,
    /// The line fits its milestone's available balance (I-58), and the
    /// request fits the contract total (I-31).
    Balance,
    /// The evidence requirements of P-34 are met.
    Evidence,
}

/// The outcome of one check on one line, or on the whole request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckResult {
    /// The line checked, or `None` for the whole request.
    pub line: Option<LineId>,
    /// The check.
    pub check: CheckKind,
    /// The reason of a failure, returned to the grantee (R-PR-02). `None`
    /// when the check passed.
    pub failure: Option<TextRef>,
}

// ---------------------------------------------------------------------------
// The release chain (I-05)
// ---------------------------------------------------------------------------

/// The typestate of one payment release (design 2.12). Its fields are
/// private, so only the methods below move it from state to state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentChain<S> {
    request: RequestId,
    grant: ProposalId,
    state: S,
}

/// Every line of the request is decided. The acceptors approved a line
/// above zero. The deliverable acceptors accepted the deliverables of a
/// milestone of the request (SoD-19).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LinesAccepted {
    acceptors: BTreeSet<AccountId>,
    deliverable_acceptors: BTreeSet<AccountId>,
    milestone_acceptor: Option<AccountId>,
}

/// The finance approver approved the payment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Approved {
    acceptors: BTreeSet<AccountId>,
    deliverable_acceptors: BTreeSet<AccountId>,
    milestone_acceptor: Option<AccountId>,
    approver: AccountId,
}

/// The payment releaser released the payment. Only
/// [`PaymentChain::release`] builds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Released {
    acceptors: BTreeSet<AccountId>,
    approver: AccountId,
    releaser: AccountId,
}

impl<S> PaymentChain<S> {
    /// The payment request.
    pub fn request(&self) -> RequestId {
        self.request
    }

    /// The grant.
    pub fn grant(&self) -> ProposalId {
        self.grant
    }
}

impl PaymentChain<LinesAccepted> {
    /// The chain of `request` whose lines `acceptors` decided, whose
    /// deliverables `deliverable_acceptors` accepted and whose milestones
    /// `milestone_acceptor` accepted, rebuilt from the projection. It needs
    /// at least one acceptor.
    fn lines_accepted(
        request: RequestId,
        grant: ProposalId,
        acceptors: BTreeSet<AccountId>,
        deliverable_acceptors: BTreeSet<AccountId>,
        milestone_acceptor: Option<AccountId>,
    ) -> Result<PaymentChain<LinesAccepted>, Refusal> {
        if acceptors.is_empty() {
            return Err(wrong_state());
        }
        Ok(PaymentChain {
            request,
            grant,
            state: LinesAccepted {
                acceptors,
                deliverable_acceptors,
                milestone_acceptor,
            },
        })
    }

    /// The approval by the finance approver `by`, who accepted none of the
    /// request's deliverables (SoD-19) and not its milestones (SoD-20).
    pub fn approve(self, by: AccountId) -> Result<PaymentChain<Approved>, Refusal> {
        if self.state.deliverable_acceptors.contains(&by) {
            return Err(guard(RuleRef::Sod19));
        }
        if self.state.milestone_acceptor == Some(by) {
            return Err(guard(RuleRef::Sod20));
        }
        Ok(PaymentChain {
            request: self.request,
            grant: self.grant,
            state: Approved {
                acceptors: self.state.acceptors,
                deliverable_acceptors: self.state.deliverable_acceptors,
                milestone_acceptor: self.state.milestone_acceptor,
                approver: by,
            },
        })
    }

    /// The assigned reviewers who approved a line above zero.
    pub fn acceptors(&self) -> &BTreeSet<AccountId> {
        &self.state.acceptors
    }
}

impl PaymentChain<Approved> {
    /// The only constructor of `Released`. The releaser `by` is not an
    /// acceptor of any line and not the approver (I-05, SoD-04, R-EX-04),
    /// accepted none of the request's deliverables (SoD-19), and did not
    /// accept its milestones (SoD-20).
    pub fn release(self, by: AccountId) -> Result<PaymentChain<Released>, Refusal> {
        if self.state.acceptors.contains(&by) || self.state.approver == by {
            return Err(guard(RuleRef::I05));
        }
        if self.state.deliverable_acceptors.contains(&by) {
            return Err(guard(RuleRef::Sod19));
        }
        if self.state.milestone_acceptor == Some(by) {
            return Err(guard(RuleRef::Sod20));
        }
        Ok(PaymentChain {
            request: self.request,
            grant: self.grant,
            state: Released {
                acceptors: self.state.acceptors,
                approver: self.state.approver,
                releaser: by,
            },
        })
    }

    /// The finance approver.
    pub fn approver(&self) -> AccountId {
        self.state.approver
    }
}

impl PaymentChain<Released> {
    /// The payment releaser.
    pub fn releaser(&self) -> AccountId {
        self.state.releaser
    }
}

/// The release record. Only [`PaymentReleased::from_chain`] builds it
/// outside the record decoder, so the releaser is never an acceptor or the
/// approver (I-05).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentReleased {
    request: RequestId,
    grant: ProposalId,
    acceptors: BTreeSet<AccountId>,
    approver: AccountId,
    releaser: AccountId,
    record_file: ContentDigest,
}

impl PaymentReleased {
    /// Every field, for the record decoder in `codec/` only (design section 3.5).
    pub(crate) fn from_decoded(
        request: RequestId,
        grant: ProposalId,
        acceptors: BTreeSet<AccountId>,
        approver: AccountId,
        releaser: AccountId,
        record_file: ContentDigest,
    ) -> Self {
        PaymentReleased {
            request,
            grant,
            acceptors,
            approver,
            releaser,
            record_file,
        }
    }

    /// The release record of a released chain, with the digest of its
    /// record-only payment record file (M5 design reading 6).
    pub fn from_chain(c: &PaymentChain<Released>, record_file: ContentDigest) -> PaymentReleased {
        PaymentReleased {
            request: c.request,
            grant: c.grant,
            acceptors: c.state.acceptors.clone(),
            approver: c.state.approver,
            releaser: c.state.releaser,
            record_file,
        }
    }

    /// The payment request.
    pub fn request(&self) -> RequestId {
        self.request
    }

    /// The grant.
    pub fn grant(&self) -> ProposalId {
        self.grant
    }

    /// The accounts that accepted lines.
    pub fn acceptors(&self) -> &BTreeSet<AccountId> {
        &self.acceptors
    }

    /// The finance approver.
    pub fn approver(&self) -> AccountId {
        self.approver
    }

    /// The payment releaser.
    pub fn releaser(&self) -> AccountId {
        self.releaser
    }

    /// The digest of the record-only payment record file. The file holds
    /// the request reference, amount and payee reference, and no bank
    /// details (M5 design reading 6).
    pub fn record_file(&self) -> ContentDigest {
        self.record_file
    }
}

// ---------------------------------------------------------------------------
// The projection
// ---------------------------------------------------------------------------

/// The status of a payment request (`SPEC/02-domain/payment-requests.md` States).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestStatus {
    /// Submitted for checks.
    Submitted,
    /// Returned with failed checks (R-PR-02).
    ChecksFailed,
    /// The submission checks passed. Line review is open.
    UnderReview,
    /// Returned with requested changes.
    ChangesRequested,
    /// Every line decided, at least one approved.
    Accepted,
    /// Approved for payment.
    PaymentApproved,
    /// Released.
    Released,
    /// Payment confirmed. Terminal.
    Paid,
    /// Every line rejected. Terminal.
    Rejected,
    /// Withdrawn before release. Terminal.
    Withdrawn,
    /// Closed by the programme manager while waiting. Terminal.
    Closed,
}

impl RequestStatus {
    /// Whether the status is terminal: PAID, REJECTED, WITHDRAWN or CLOSED.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            RequestStatus::Paid
                | RequestStatus::Rejected
                | RequestStatus::Withdrawn
                | RequestStatus::Closed
        )
    }

    /// Whether the request's lines are pending: not yet released, rejected,
    /// withdrawn or closed.
    pub const fn pending(self) -> bool {
        matches!(
            self,
            RequestStatus::Submitted
                | RequestStatus::ChecksFailed
                | RequestStatus::UnderReview
                | RequestStatus::ChangesRequested
                | RequestStatus::Accepted
                | RequestStatus::PaymentApproved
        )
    }

    /// Whether the request's approved lines count as paid.
    pub const fn paid(self) -> bool {
        matches!(self, RequestStatus::Released | RequestStatus::Paid)
    }
}

/// One line of a request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Line {
    /// The milestone.
    milestone: MilestoneId,
    /// The requested amount.
    requested: PosAmount,
    /// The deciding reviewer and the approved amount.
    decision: Option<(AccountId, NonNegAmount)>,
    /// The evidence as the lead gave it, which the checks runner judges
    /// (I-32, R-PR-02, lane m10/checks-runner).
    evidence: LineEvidence,
}

impl Line {
    /// The amount the line holds against its milestone: the approved
    /// amount once decided, the requested amount before.
    fn holds(&self) -> Option<NonNegAmount> {
        match self.decision {
            Some((_, a)) => Some(a),
            None => NonNegAmount::new(self.requested.amount()).ok(),
        }
    }
}

/// One payment request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Request {
    /// The grant.
    grant: ProposalId,
    /// Milestone claim or hardship contribution.
    kind: PaymentKind,
    /// The lines.
    lines: BTreeMap<LineId, Line>,
    /// The status.
    status: RequestStatus,
    /// The snapshot of the passed submission checks (I-32).
    submission: Option<ContentDigest>,
    /// The snapshot of the passed acceptance checks (I-32).
    acceptance: Option<ContentDigest>,
    /// The finance approver.
    approver: Option<AccountId>,
    /// The payment releaser.
    releaser: Option<AccountId>,
    /// The committee outcomes on the deliverables, per milestone of the
    /// request that has one (R-PR-13).
    deliverables: BTreeMap<MilestoneId, Deliverables>,
    /// The FSTP coordinator's acceptance of the milestones of the request
    /// (R-PR-14, I-99).
    milestone_acceptance: Option<MilestoneAcceptance>,
}

/// The FSTP coordinator's acceptance of the milestones of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct MilestoneAcceptance {
    /// The coordinator (I-99, SoD-20).
    by: AccountId,
    /// The P-80 in force at the acceptance. It judges the quorum of I-98
    /// for this request from then on, since the committee is done.
    needed: usize,
}

/// The committee outcomes on the deliverables of one milestone of a
/// request. Changes requested leaves no trace here: it returns the request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Deliverables {
    /// The assigned reviewers who accepted them.
    accepted: BTreeSet<AccountId>,
    /// Whether a reviewer rejected them.
    rejected: bool,
}

impl Deliverables {
    /// Where they stand when `needed` acceptances are asked for (P-80).
    fn status(&self, needed: usize) -> DeliverableStatus {
        let acceptances = self.accepted.len();
        if self.rejected {
            DeliverableStatus::Rejected {
                acceptances,
                needed,
            }
        } else if acceptances >= needed {
            DeliverableStatus::Accepted {
                acceptances,
                needed,
            }
        } else {
            DeliverableStatus::Open {
                acceptances,
                needed,
            }
        }
    }
}

impl Request {
    /// Where the deliverables of `milestone` stand when `needed`
    /// acceptances are asked for (P-80, I-98).
    fn deliverable_status(&self, milestone: MilestoneId, needed: usize) -> DeliverableStatus {
        self.deliverables
            .get(&milestone)
            .map_or(Deliverables::default().status(needed), |d| d.status(needed))
    }

    /// The milestones of the request, each once, in id order.
    fn milestones(&self) -> BTreeSet<MilestoneId> {
        self.lines.values().map(|l| l.milestone).collect()
    }

    /// The milestones with a line approved above zero: the ones whose
    /// deliverables I-98 asks to be accepted before finance approval.
    fn approved_milestones(&self) -> BTreeSet<MilestoneId> {
        self.lines
            .values()
            .filter(|l| l.decision.is_some_and(|(_, a)| a.amount().minor() > 0))
            .map(|l| l.milestone)
            .collect()
    }

    /// The assigned reviewers who accepted the deliverables of any
    /// milestone of the request (SoD-19).
    fn deliverable_acceptors(&self) -> BTreeSet<AccountId> {
        self.deliverables
            .values()
            .flat_map(|d| d.accepted.iter().copied())
            .collect()
    }

    /// Whether a reviewer rejected the deliverables of a milestone of the
    /// request, so it can never be approved.
    fn deliverables_rejected(&self) -> bool {
        self.deliverables.values().any(|d| d.rejected)
    }
    /// The sum of the approved amounts of the decided lines. `None` when nothing.
    fn approved_total(&self) -> Option<NonNegAmount> {
        self.lines
            .values()
            .filter_map(|l| l.decision.map(|(_, a)| a))
            .fold(None, |acc, a| add_opt(acc, Some(a)))
    }

    /// The assigned reviewers who approved a line above zero (I-05 NOTE).
    /// A reviewer who only rejected lines, approving 0.00, accepted none.
    fn acceptors(&self) -> BTreeSet<AccountId> {
        self.lines
            .values()
            .filter_map(|l| l.decision)
            .filter(|(_, a)| a.amount().minor() > 0)
            .map(|(a, _)| a)
            .collect()
    }
}

/// Payment part of the projection: every payment request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentState {
    requests: BTreeMap<RequestId, Request>,
}

impl PaymentState {
    /// The payment state before any record.
    pub(crate) const fn genesis() -> PaymentState {
        PaymentState {
            requests: BTreeMap::new(),
        }
    }

    /// The status of `request`.
    pub fn status(&self, request: RequestId) -> Option<RequestStatus> {
        self.requests.get(&request).map(|r| r.status)
    }

    /// The grant of `request`.
    pub fn grant_of(&self, request: RequestId) -> Option<ProposalId> {
        self.requests.get(&request).map(|r| r.grant)
    }

    /// The finance approver of `request`, once approved (lane m6/mailbox:
    /// the mailbox offers no release to the approver, SoD-04, I-05).
    pub fn approver(&self, request: RequestId) -> Option<AccountId> {
        self.requests.get(&request).and_then(|r| r.approver)
    }

    /// The releaser of `request`, once released.
    pub fn releaser(&self, request: RequestId) -> Option<AccountId> {
        self.requests.get(&request).and_then(|r| r.releaser)
    }

    /// Whether `account` decided a line or accepted deliverables of
    /// `request`, so it may not accept its milestones (SoD-20).
    pub fn decided_by(&self, request: RequestId, account: AccountId) -> bool {
        self.requests.get(&request).is_some_and(|r| {
            r.lines
                .values()
                .filter_map(|l| l.decision)
                .any(|(who, _)| who == account)
                || r.deliverables
                    .values()
                    .any(|d| d.accepted.contains(&account))
        })
    }

    /// Whether `account` accepted the deliverables of `milestone` in
    /// `request`, so they record no further outcome on it (R-PR-13).
    pub fn accepted_deliverables(
        &self,
        request: RequestId,
        milestone: MilestoneId,
        account: AccountId,
    ) -> bool {
        self.requests
            .get(&request)
            .and_then(|r| r.deliverables.get(&milestone))
            .is_some_and(|d| d.accepted.contains(&account))
    }

    /// The FSTP coordinator who accepted the milestones of `request`
    /// (R-PR-14, I-99), once accepted.
    pub fn milestone_acceptor(&self, request: RequestId) -> Option<AccountId> {
        self.requests
            .get(&request)
            .and_then(|r| r.milestone_acceptance)
            .map(|a| a.by)
    }

    fn of(&self, grant: ProposalId) -> impl Iterator<Item = &Request> {
        self.requests.values().filter(move |r| r.grant == grant)
    }

    /// The assigned reviewers who accepted deliverables of `request`
    /// (SoD-19), so the mailbox offers them neither its approval nor its
    /// release.
    pub fn deliverable_acceptors(&self, request: RequestId) -> BTreeSet<AccountId> {
        self.requests
            .get(&request)
            .map(Request::deliverable_acceptors)
            .unwrap_or_default()
    }

    /// A read view of every request, in id order (M5 lane L-API). It
    /// names a hardship request's kind only, never its vault evidence
    /// reference (I-86).
    pub fn summaries(&self) -> impl Iterator<Item = RequestSummary> + '_ {
        self.requests.iter().map(|(id, r)| RequestSummary {
            request: *id,
            grant: r.grant,
            hardship: matches!(r.kind, PaymentKind::Hardship(_)),
            status: r.status,
            submission_passed: r.submission.is_some(),
            acceptance_passed: r.acceptance.is_some(),
            lines: r
                .lines
                .iter()
                .map(|(line, l)| LineSummary {
                    line: *line,
                    milestone: l.milestone,
                    requested: l.requested,
                    decision: l.decision,
                })
                .collect(),
        })
    }
}

/// A read view of one payment request (M5 lane L-API).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSummary {
    /// The request.
    pub request: RequestId,
    /// The grant.
    pub grant: ProposalId,
    /// Whether it is a hardship contribution.
    pub hardship: bool,
    /// The status.
    pub status: RequestStatus,
    /// Whether the submission checks passed (I-32).
    pub submission_passed: bool,
    /// Whether the acceptance checks passed (I-32).
    pub acceptance_passed: bool,
    /// The lines, in id order.
    pub lines: Vec<LineSummary>,
}

/// A read view of one line of a payment request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineSummary {
    /// The line.
    pub line: LineId,
    /// The milestone it claims.
    pub milestone: MilestoneId,
    /// The requested amount.
    pub requested: PosAmount,
    /// The deciding reviewer and the approved amount, once decided.
    pub decision: Option<(AccountId, NonNegAmount)>,
}

// ---------------------------------------------------------------------------
// Read API for lane L-MONEY's other modules
// ---------------------------------------------------------------------------

/// The paid total of `grant`: the approved amounts of the lines of its
/// RELEASED and PAID requests (I-64). `None` when nothing was paid.
pub(crate) fn paid_total(state: &State, grant: ProposalId) -> Option<NonNegAmount> {
    state
        .payments
        .of(grant)
        .filter(|r| r.status.paid())
        .flat_map(|r| r.lines.values())
        .filter_map(|l| l.decision.map(|(_, a)| a))
        .fold(None, |acc, a| add_opt(acc, Some(a)))
}

/// Paid plus pending on `milestone` of `grant` (I-58). `None` when nothing.
fn used(state: &State, grant: ProposalId, milestone: MilestoneId) -> Option<NonNegAmount> {
    used_except(state, grant, milestone, None)
}

/// [`used`] without the lines of `except`, the request a resubmission
/// withdraws in the same batch (M5 design reading 4).
fn used_except(
    state: &State,
    grant: ProposalId,
    milestone: MilestoneId,
    except: Option<RequestId>,
) -> Option<NonNegAmount> {
    state
        .payments
        .requests
        .iter()
        .filter(|(id, r)| r.grant == grant && Some(**id) != except)
        .map(|(_, r)| r)
        .filter(|r| r.status.paid() || r.status.pending())
        .flat_map(|r| r.lines.values())
        .filter(|l| l.milestone == milestone)
        .filter_map(Line::holds)
        .fold(None, |acc, a| add_opt(acc, Some(a)))
}

/// Paid plus pending per milestone of `grant`, for the milestones where
/// it is above zero (I-58, I-61).
pub(crate) fn claimed(state: &State, grant: ProposalId) -> BTreeMap<MilestoneId, NonNegAmount> {
    let milestones: BTreeSet<MilestoneId> = state
        .payments
        .of(grant)
        .flat_map(|r| r.lines.values())
        .map(|l| l.milestone)
        .collect();
    milestones
        .into_iter()
        .filter_map(|m| used(state, grant, m).map(|a| (m, a)))
        .filter(|(_, a)| a.amount().minor() > 0)
        .collect()
}

/// The milestones of `grant` with a line approved above zero in a request
/// that was not withdrawn or closed (I-15, P-65).
pub(crate) fn accepted_milestones(state: &State, grant: ProposalId) -> BTreeSet<MilestoneId> {
    state
        .payments
        .of(grant)
        .filter(|r| !matches!(r.status, RequestStatus::Withdrawn | RequestStatus::Closed))
        .flat_map(|r| r.lines.values())
        .filter(|l| l.decision.is_some_and(|(_, a)| a.amount().minor() > 0))
        .map(|l| l.milestone)
        .collect()
}

/// Whether every payment request of `grant` is terminal (NOTE 12).
pub(crate) fn all_terminal(state: &State, grant: ProposalId) -> bool {
    state.payments.of(grant).all(|r| r.status.is_terminal())
}

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

/// The request `request`.
fn request_of(state: &State, request: RequestId) -> Result<&Request, Refusal> {
    state.payments.requests.get(&request).ok_or_else(unknown)
}

/// Refuses unless the actor holds `role` in the programme of `grant`, and
/// returns the actor.
fn holder(state: &State, grant: ProposalId, role: Role, ctx: &Ctx) -> Result<AccountId, Refusal> {
    let by = crate::policy::actor_account(ctx)?;
    let s = subject(state, grant)?;
    crate::policy::require_holder(state, by, s.programme, &[role], ctx.now)?;
    Ok(by)
}

/// Refuses unless the actor holds a reviewer assignment on `grant` that
/// passes the structural reviewer checks, and returns the actor with its
/// `HasConflict` question (I-03, SoD-12).
fn reviewer(state: &State, grant: ProposalId, ctx: &Ctx) -> Result<(AccountId, Query), Refusal> {
    let by = crate::policy::actor_account(ctx)?;
    crate::assignment::qualifying_assignment(state, by, grant, AssignmentKind::Reviewer, ctx.now)
        .ok_or_else(inactive)?;
    Ok((by, crate::assignment::conflict_query(state, by, grant)))
}

/// One `RequestPayment`, as the command carries it.
struct Ask<'a> {
    request: RequestId,
    grant: ProposalId,
    kind: PaymentKind,
    lines: &'a [PaymentLine],
    replaces: Option<RequestId>,
}

/// The records of a `RequestPayment`. A resubmission first withdraws the
/// request it replaces, in the same batch, so the new lines are checked
/// against paid plus pending without the old ones (M5 design reading 4).
fn check_request(state: &State, ask: &Ask<'_>, ctx: &Ctx) -> Result<Vec<Record>, Refusal> {
    let Ask {
        request,
        grant,
        kind,
        lines,
        replaces,
    } = *ask;
    let by = crate::proposal::life::require_lead(state, grant, ctx)?;
    let s = subject(state, grant)?;
    if s.state != StateTag::InExecution {
        return Err(wrong_state());
    }
    let mut out = Vec::new();
    if let Some(old) = replaces {
        let r = request_of(state, old)?;
        if r.grant != grant
            || !matches!(
                r.status,
                RequestStatus::ChecksFailed | RequestStatus::ChangesRequested
            )
        {
            return Err(wrong_state());
        }
        out.push(Record::PaymentRequestWithdrawn { request: old, by });
    }
    if state.payments.requests.contains_key(&request)
        || state.used_ids.contains(UsedId::Request(request))
    {
        return Err(reused());
    }
    if lines.is_empty() {
        return Err(invalid());
    }
    let ids: BTreeSet<LineId> = lines.iter().map(|l| l.line).collect();
    if ids.len() != lines.len()
        || ids
            .iter()
            .any(|l| state.used_ids.contains(UsedId::Line(*l)))
    {
        return Err(reused());
    }
    let contract = crate::grant::contract_milestones(state, grant).ok_or_else(unknown)?;
    let mut asked: BTreeMap<MilestoneId, NonNegAmount> = BTreeMap::new();
    for l in lines {
        let Some((_, amount, _)) = contract.iter().find(|(m, _, _)| *m == l.milestone) else {
            return Err(invalid());
        };
        if state.money.milestone_closed(grant, l.milestone) {
            return Err(wrong_state());
        }
        if l.amount.amount().currency() != s.currency {
            return Err(invalid());
        }
        let line = NonNegAmount::new(l.amount.amount()).map_err(|_| invalid())?;
        let total = add_opt(asked.get(&l.milestone).copied(), Some(line)).ok_or_else(invalid)?;
        asked.insert(l.milestone, total);
        let claimed = add_opt(
            used_except(state, grant, l.milestone, replaces),
            Some(total),
        )
        .ok_or_else(invalid)?;
        if !at_most(claimed.amount(), amount.amount())? {
            return Err(invalid());
        }
    }
    out.push(Record::PaymentRequested {
        request,
        grant,
        kind,
        lines: lines.to_vec(),
    });
    Ok(out)
}

/// Whether line review is open on a request in `status`: only after the
/// submission checks passed (I-32).
fn open_for_review(status: RequestStatus) -> bool {
    status == RequestStatus::UnderReview
}

/// The records of a `RecordChecks`, by the System from the checks runner.
/// The submission run needs SUBMITTED, the acceptance run UNDER_REVIEW.
/// Every result names a line of the request or the whole request, and
/// every line has at least one result (I-32, R-PR-02).
fn check_checks(
    state: &State,
    request: RequestId,
    phase: CheckPhase,
    results: &[CheckResult],
    snapshot: ContentDigest,
    ctx: &Ctx,
) -> Result<Vec<Record>, Refusal> {
    if !matches!(ctx.actor, Actor::System(_)) {
        return Err(Refusal::new(
            RuleRef::Actor,
            crate::refusal::RefusalReason::WrongActor,
        ));
    }
    let r = request_of(state, request)?;
    let wanted = match phase {
        CheckPhase::Submission => RequestStatus::Submitted,
        CheckPhase::Acceptance => RequestStatus::UnderReview,
    };
    if r.status != wanted {
        return Err(wrong_state());
    }
    let named: BTreeSet<LineId> = results.iter().filter_map(|c| c.line).collect();
    let covered = r.lines.keys().all(|l| named.contains(l));
    if results.is_empty() || !covered || named.iter().any(|l| !r.lines.contains_key(l)) {
        return Err(invalid());
    }
    Ok(vec![Record::ChecksRecorded {
        request,
        phase,
        results: results.to_vec(),
        snapshot,
    }])
}

/// A checked `AcceptLine`, with the acting reviewer and its question.
struct LinePlan {
    record: Record,
    grant: ProposalId,
    reviewer: AccountId,
    conflict: Query,
}

fn check_line(
    state: &State,
    request: RequestId,
    line: LineId,
    approved: NonNegAmount,
    reason: Option<TextRef>,
    ctx: &Ctx,
) -> Result<LinePlan, Refusal> {
    let r = request_of(state, request)?;
    let (by, conflict) = reviewer(state, r.grant, ctx)?;
    if !open_for_review(r.status) {
        return Err(wrong_state());
    }
    let l = r.lines.get(&line).ok_or_else(unknown)?;
    if l.decision.is_some() {
        return Err(wrong_state());
    }
    if !at_most(approved.amount(), l.requested.amount())? {
        return Err(invalid());
    }
    if approved.amount() != l.requested.amount() && reason.is_none() {
        return Err(invalid());
    }
    // I-32: the decision that makes the request ACCEPTED needs passed
    // submission and acceptance checks with their snapshots.
    let completes = r
        .lines
        .iter()
        .all(|(id, x)| *id == line || x.decision.is_some());
    let accepts = approved.amount().minor() > 0
        || r.lines
            .values()
            .any(|x| x.decision.is_some_and(|(_, a)| a.amount().minor() > 0));
    if completes && accepts && (r.submission.is_none() || r.acceptance.is_none()) {
        return Err(guard(RuleRef::I32));
    }
    Ok(LinePlan {
        record: Record::LineAccepted {
            request,
            line,
            by,
            approved,
            reason,
        },
        grant: r.grant,
        reviewer: by,
        conflict,
    })
}

fn check_changes(
    state: &State,
    request: RequestId,
    reason: TextRef,
    ctx: &Ctx,
) -> Result<LinePlan, Refusal> {
    let r = request_of(state, request)?;
    let (by, conflict) = reviewer(state, r.grant, ctx)?;
    if !open_for_review(r.status) {
        return Err(wrong_state());
    }
    Ok(LinePlan {
        record: Record::PaymentChangesRequested {
            request,
            by,
            reason,
        },
        grant: r.grant,
        reviewer: by,
        conflict,
    })
}

/// The checked `DecideDeliverables` (R-PR-13, decided 2026-12-16). The
/// actor is an assigned reviewer of the grant, and the request is in
/// UNDER_REVIEW or ACCEPTED. The milestone is one a line of the request
/// claims, its deliverables are neither accepted under P-80 nor rejected,
/// and the reviewer has not accepted them yet. An acceptance needs the
/// passed acceptance checks with their snapshot (I-32).
fn check_deliverables(
    state: &State,
    request: RequestId,
    milestone: MilestoneId,
    outcome: DeliverableOutcome,
    ctx: &Ctx,
) -> Result<LinePlan, Refusal> {
    let r = request_of(state, request)?;
    let (by, conflict) = reviewer(state, r.grant, ctx)?;
    if !matches!(
        r.status,
        RequestStatus::UnderReview | RequestStatus::Accepted
    ) || r.milestone_acceptance.is_some()
    {
        return Err(wrong_state());
    }
    if !r.milestones().contains(&milestone) {
        return Err(unknown());
    }
    let needed = p80(state, r.grant)?;
    if !matches!(
        r.deliverable_status(milestone, needed),
        DeliverableStatus::Open { .. }
    ) || r
        .deliverables
        .get(&milestone)
        .is_some_and(|d| d.accepted.contains(&by))
    {
        return Err(wrong_state());
    }
    if outcome == DeliverableOutcome::Accepted && (r.submission.is_none() || r.acceptance.is_none())
    {
        return Err(guard(RuleRef::I32));
    }
    Ok(LinePlan {
        record: Record::DeliverablesDecided {
            request,
            milestone,
            by,
            outcome,
        },
        grant: r.grant,
        reviewer: by,
        conflict,
    })
}

/// Whether the grant is COMPLETED or TERMINATED. Its counted sum is then
/// its paid total (I-64), so no further payment may be approved or
/// released: a release would raise the sum I-14 counts.
fn grant_closed(state: &State, grant: ProposalId) -> Result<bool, Refusal> {
    Ok(matches!(
        subject(state, grant)?.state,
        StateTag::Completed | StateTag::Terminated
    ))
}

/// The chain of `request` with its lines decided.
fn chain_of(request: RequestId, r: &Request) -> Result<PaymentChain<LinesAccepted>, Refusal> {
    if r.lines.values().any(|l| l.decision.is_none()) {
        return Err(wrong_state());
    }
    PaymentChain::lines_accepted(
        request,
        r.grant,
        r.acceptors(),
        r.deliverable_acceptors(),
        r.milestone_acceptance.map(|a| a.by),
    )
}

/// The checked `AcceptMilestones` (R-PR-14, I-03, I-99, SoD-20). The actor
/// is an FSTP coordinator of the grant's programme, with no declared or
/// detected conflict on the proposal. The request is ACCEPTED
/// on a grant still open, its deliverables are accepted (I-98), and its
/// milestones are not accepted yet. The coordinator decided none of its
/// lines and accepted none of its deliverables.
fn check_milestones(state: &State, request: RequestId, ctx: &Ctx) -> Result<Vec<Record>, Refusal> {
    let r = request_of(state, request)?;
    let by = holder(state, r.grant, Role::FstpCoordinator, ctx)?;
    // I-03: the conflict comes before the request's state, as it does for
    // the knock-out check (`roles-and-sod.md` Conflict declarations).
    if state.review().conflict_fact(by, r.grant) {
        return Err(guard(RuleRef::I03));
    }
    if r.status != RequestStatus::Accepted
        || r.milestone_acceptance.is_some()
        || grant_closed(state, r.grant)?
    {
        return Err(wrong_state());
    }
    require_accepted_deliverables(state, r)?;
    if state.payments.decided_by(request, by) {
        return Err(guard(RuleRef::Sod20));
    }
    Ok(vec![Record::MilestonesAccepted { request, by }])
}

/// The P-80 that judges the deliverables of `r` (I-98): the one in force
/// when the coordinator accepted its milestones, or the live one before
/// that. The committee records nothing after that acceptance, so a later
/// P-80 could never be met.
fn quorum(state: &State, r: &Request) -> Result<usize, Refusal> {
    match r.milestone_acceptance {
        Some(a) => Ok(a.needed),
        None => p80(state, r.grant),
    }
}

/// I-98: refuses unless the deliverables of every milestone of `r` with a
/// line approved above zero are accepted under its [`quorum`], and no
/// milestone of `r` has rejected deliverables, whatever its line amounts.
fn require_accepted_deliverables(state: &State, r: &Request) -> Result<(), Refusal> {
    let needed = quorum(state, r)?;
    if !r.deliverables_rejected()
        && r.approved_milestones().into_iter().all(|m| {
            matches!(
                r.deliverable_status(m, needed),
                DeliverableStatus::Accepted { .. }
            )
        })
    {
        Ok(())
    } else {
        Err(guard(RuleRef::I98))
    }
}

/// The records of the payment commands that ask the vault nothing.
fn decide_plain(state: &State, cmd: &Command, ctx: &Ctx) -> Result<Vec<Record>, Refusal> {
    match cmd {
        Command::RequestPayment {
            request,
            grant,
            kind,
            lines,
            replaces,
        } => check_request(
            state,
            &Ask {
                request: *request,
                grant: *grant,
                kind: *kind,
                lines,
                replaces: *replaces,
            },
            ctx,
        ),
        Command::RecordChecks {
            request,
            phase,
            results,
            snapshot,
        } => check_checks(state, *request, *phase, results, *snapshot, ctx),
        Command::ApprovePayment { request } => {
            let r = request_of(state, *request)?;
            let by = holder(state, r.grant, Role::FinanceApprover, ctx)?;
            if r.status != RequestStatus::Accepted || grant_closed(state, r.grant)? {
                return Err(wrong_state());
            }
            require_accepted_deliverables(state, r)?;
            // I-99: the coordinator accepted the milestones first.
            if r.milestone_acceptance.is_none() {
                return Err(guard(RuleRef::I99));
            }
            let approved = chain_of(*request, r)?.approve(by)?;
            Ok(vec![Record::PaymentApproved {
                request: approved.request(),
                by: approved.approver(),
            }])
        }
        Command::AcceptMilestones { request } => check_milestones(state, *request, ctx),
        Command::ReleasePayment {
            request,
            record_file,
        } => {
            let r = request_of(state, *request)?;
            let by = holder(state, r.grant, Role::PaymentReleaser, ctx)?;
            if r.status != RequestStatus::PaymentApproved || grant_closed(state, r.grant)? {
                return Err(wrong_state());
            }
            // I-31: released plus this request stays within the contract
            // amount, the granted total of the effective version.
            let granted = state.money.granted(r.grant).ok_or_else(unknown)?;
            let total =
                add_opt(paid_total(state, r.grant), r.approved_total()).ok_or_else(wrong_state)?;
            if !at_most(total.amount(), granted.amount())? {
                return Err(guard(RuleRef::I31));
            }
            let approver = r.approver.ok_or_else(wrong_state)?;
            let released = chain_of(*request, r)?.approve(approver)?.release(by)?;
            Ok(vec![Record::PaymentReleased(PaymentReleased::from_chain(
                &released,
                *record_file,
            ))])
        }
        Command::ConfirmPaid { request } => {
            let r = request_of(state, *request)?;
            match ctx.actor {
                Actor::System(SystemCause::PaymentPort) => {}
                Actor::Account(_) => {
                    holder(state, r.grant, Role::FinanceApprover, ctx)?;
                }
                Actor::System(_) => {
                    return Err(Refusal::new(
                        RuleRef::Actor,
                        crate::refusal::RefusalReason::WrongActor,
                    ));
                }
            }
            if r.status != RequestStatus::Released {
                return Err(wrong_state());
            }
            Ok(vec![Record::PaymentConfirmed {
                request: *request,
                by: ctx.actor,
            }])
        }
        Command::WithdrawPaymentRequest { request } => {
            let r = request_of(state, *request)?;
            let by = crate::proposal::life::require_lead(state, r.grant, ctx)?;
            if !r.status.pending() {
                return Err(wrong_state());
            }
            Ok(vec![Record::PaymentRequestWithdrawn {
                request: *request,
                by,
            }])
        }
        Command::ClosePaymentRequest { request, reason } => {
            let r = request_of(state, *request)?;
            let by = holder(state, r.grant, Role::ProgrammeManager, ctx)?;
            let waiting = matches!(
                r.status,
                RequestStatus::ChecksFailed | RequestStatus::ChangesRequested
            );
            // Decided 2026-12-16: rejected deliverables block approval for
            // good, so the request may be closed while it waits in review.
            let blocked = matches!(
                r.status,
                RequestStatus::UnderReview | RequestStatus::Accepted
            ) && r.deliverables_rejected();
            if !waiting && !blocked {
                return Err(wrong_state());
            }
            Ok(vec![Record::PaymentRequestClosed {
                request: *request,
                by,
                reason: *reason,
            }])
        }
        _ => Err(wrong_state()),
    }
}

/// The checked line review of `cmd`, for the two commands that need a reviewer act.
fn review_plan(state: &State, cmd: &Command, ctx: &Ctx) -> Result<Option<LinePlan>, Refusal> {
    match cmd {
        Command::AcceptLine {
            request,
            line,
            approved,
            reason,
        } => check_line(state, *request, *line, *approved, *reason, ctx).map(Some),
        Command::RequestPaymentChanges { request, reason } => {
            check_changes(state, *request, *reason, ctx).map(Some)
        }
        Command::DecideDeliverables {
            request,
            milestone,
            outcome,
        } => check_deliverables(state, *request, *milestone, *outcome, ctx).map(Some),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Engine entry points of this lane, called by `crate::engine`.
// ---------------------------------------------------------------------------

/// The P-36 hold of the programme of `grant`, from its live value
/// `{"days":N}` as `fstp-programme` records it. Without a readable value
/// the release fails closed (I-33).
fn p36(state: &State, grant: ProposalId) -> Result<Days, Refusal> {
    let refused = guard(RuleRef::Param(ParamId::P36));
    let s = subject(state, grant)?;
    let value = crate::policy::live_values(state, s.programme)
        .and_then(|l| l.opaque.get(&ParamId::P36))
        .ok_or(refused)?;
    let parsed = fstp_json::parse(value.as_str().as_bytes()).map_err(|_| refused)?;
    let fstp_json::Value::Object(o) = &parsed else {
        return Err(refused);
    };
    let days = match o.get("days") {
        Some(fstp_json::Value::Number(n)) if o.len() == 1 => n.as_u64(),
        _ => None,
    };
    days.and_then(|d| u16::try_from(d).ok())
        .map(Days::new)
        .ok_or(refused)
}

/// The P-80 of the programme of `grant`: how many distinct assigned
/// reviewers must accept a milestone's deliverables (R-PR-13, I-98). Its
/// live value is a whole JSON number, as `fstp-programme` records it. 0
/// means that the programme has no committee review. Without a value the spec default 1 applies. A value that does not
/// read as such a number refuses, so the approval fails closed.
fn p80(state: &State, grant: ProposalId) -> Result<usize, Refusal> {
    let refused = guard(RuleRef::Param(ParamId::P80));
    let s = subject(state, grant)?;
    let live = crate::policy::live_values(state, s.programme).ok_or(refused)?;
    let Some(value) = live.opaque.get(&ParamId::P80) else {
        return Ok(1);
    };
    match fstp_json::parse(value.as_str().as_bytes()).map_err(|_| refused)? {
        fstp_json::Value::Number(n) => n
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(refused),
        _ => Err(refused),
    }
}

/// The committee outcome on the deliverables of each milestone of
/// `request`, in milestone id order, under the P-80 that judges it
/// (R-PR-13, I-98). `None` for an unknown request or when P-80 does not
/// read. It names no reviewer, so it can be shown to the grantee.
pub fn deliverables_of(
    state: &State,
    request: RequestId,
) -> Option<Vec<(MilestoneId, DeliverableStatus)>> {
    let r = state.payments.requests.get(&request)?;
    let needed = quorum(state, r).ok()?;
    Some(
        r.milestones()
            .into_iter()
            .map(|m| (m, r.deliverable_status(m, needed)))
            .collect(),
    )
}

/// Whether finance may approve `request` now as far as its deliverables
/// go (I-98): every milestone with a line approved above zero has accepted
/// deliverables, and none has rejected ones. The mailbox reads it, so it offers no approval the
/// guard would refuse.
pub fn deliverables_ready(state: &State, request: RequestId) -> bool {
    state
        .payments
        .requests
        .get(&request)
        .is_some_and(|r| require_accepted_deliverables(state, r).is_ok())
}

/// Whether `request` waits for the FSTP coordinator's milestone acceptance
/// (R-PR-14, I-99): it is ACCEPTED on a grant still open, its deliverables are
/// accepted (I-98), and no coordinator accepted its milestones yet.
#[must_use]
pub fn milestones_waiting(state: &State, request: RequestId) -> bool {
    state.payments.requests.get(&request).is_some_and(|r| {
        r.status == RequestStatus::Accepted
            && r.milestone_acceptance.is_none()
            && matches!(grant_closed(state, r.grant), Ok(false))
            && require_accepted_deliverables(state, r).is_ok()
    })
}

/// Whether approval of `request` waits only for committee acceptances
/// (R-PR-13, I-98): no milestone was rejected, P-80 reads, and a milestone
/// with a line approved above zero lacks acceptances. A milestone whose
/// lines all ended at zero needs none, so it keeps no request waiting.
#[must_use]
pub fn deliverables_waiting(state: &State, request: RequestId) -> bool {
    state.payments.requests.get(&request).is_some_and(|r| {
        !r.deliverables_rejected()
            && quorum(state, r).is_ok()
            && require_accepted_deliverables(state, r).is_err()
    })
}

/// Whether `request` still waits for a committee outcome of `reviewer`
/// (R-PR-13, I-98): [`deliverables_waiting`] holds, and a milestone with a
/// line approved above zero lacks acceptances and `reviewer` has not
/// accepted it yet. The caller checks that they are an assigned reviewer
/// of the grant. The queues read it, so they offer no outcome the guard
/// would refuse.
#[must_use]
pub fn deliverables_wait_for(state: &State, request: RequestId, reviewer: AccountId) -> bool {
    deliverables_waiting(state, request)
        && state.payments.requests.get(&request).is_some_and(|r| {
            let Ok(needed) = quorum(state, r) else {
                return false;
            };
            r.approved_milestones().into_iter().any(|m| {
                matches!(
                    r.deliverable_status(m, needed),
                    DeliverableStatus::Open { .. }
                ) && !state.payments.accepted_deliverables(request, m, reviewer)
            })
        })
}

/// The vault question of an approval or a release, with the rule a "no"
/// refuses under. A hardship approval asks `HardshipEvidenceVerified`
/// (R-PR-04). A release asks `BankReleasable` at the command's instant
/// under P-36 (I-33). Both fail closed.
fn vault_question(
    state: &State,
    cmd: &Command,
    ctx: &Ctx,
) -> Result<Option<(Query, RuleRef)>, Refusal> {
    Ok(match cmd {
        Command::ApprovePayment { request } => {
            let r = request_of(state, *request)?;
            match r.kind {
                PaymentKind::Hardship(evidence) => Some((
                    Query::HardshipEvidenceVerified {
                        grant: r.grant,
                        evidence,
                    },
                    RuleRef::Rpr04,
                )),
                PaymentKind::Milestone => None,
            }
        }
        Command::ReleasePayment { request, .. } => {
            let grant = request_of(state, *request)?.grant;
            Some((
                Query::BankReleasable {
                    grant,
                    at: ctx.now,
                    hold: p36(state, grant)?,
                },
                RuleRef::I33,
            ))
        }
        _ => None,
    })
}

/// The vault questions of the payment request commands: `HasConflict` for
/// the reviewer of a line decision or a change request (I-03, SoD-12),
/// and the question of an approval or a release.
pub(crate) fn queries(state: &State, cmd: &Command, ctx: &Ctx) -> Result<Vec<Query>, Refusal> {
    match review_plan(state, cmd, ctx)? {
        Some(plan) => Ok(vec![plan.conflict]),
        None => {
            decide_plain(state, cmd, ctx)?;
            Ok(vault_question(state, cmd, ctx)?
                .map(|(q, _)| q)
                .into_iter()
                .collect())
        }
    }
}

/// The records of the payment request commands.
pub(crate) fn decide(
    state: &State,
    cmd: &Command,
    ctx: &Ctx,
    answers: &Answers,
) -> Result<Vec<Record>, Refusal> {
    let Some(plan) = review_plan(state, cmd, ctx)? else {
        let mut out = decide_plain(state, cmd, ctx)?;
        if let Some((q, rule)) = vault_question(state, cmd, ctx)?
            && !record_answer(&mut out, &q, answers)?
        {
            return Err(vault(rule));
        }
        return Ok(out);
    };
    let act = crate::assignment::reviewer_act_on(
        state,
        plan.reviewer,
        plan.grant,
        AssignmentKind::Reviewer,
        ctx.now,
        answers,
    )?;
    act.require_proposal(plan.grant)?;
    let mut out = vec![plan.record];
    record_answer(&mut out, &plan.conflict, answers)?;
    Ok(out)
}

/// The request `request` for a fold.
fn request_mut(state: &mut State, request: RequestId) -> Result<&mut Request, FoldError> {
    state
        .payments
        .requests
        .get_mut(&request)
        .ok_or(FoldError::UnknownEntity)
}

/// Moves `request` from one of `from` to `to`, for a fold.
fn move_status<'a>(
    state: &'a mut State,
    request: RequestId,
    from: &[RequestStatus],
    to: RequestStatus,
) -> Result<&'a mut Request, FoldError> {
    let r = request_mut(state, request)?;
    if !from.contains(&r.status) {
        return Err(FoldError::Inconsistent);
    }
    r.status = to;
    Ok(r)
}

/// Folds a payment request record. The fold checks structure only and
/// re-runs no guard, so it follows a release that breaks I-05.
pub(crate) fn apply(
    state: &mut State,
    seq: fstp_ledger::Seq,
    at: Timestamp,
    record: &Record,
) -> Result<(), FoldError> {
    let _ = (seq, at);
    use RequestStatus as S;
    match record {
        Record::PaymentRequested {
            request,
            grant,
            kind,
            lines,
        } => {
            crate::proposal::draft::draft(state, *grant).ok_or(FoldError::UnknownEntity)?;
            let ids: BTreeSet<LineId> = lines.iter().map(|l| l.line).collect();
            let taken = state.used_ids.contains(UsedId::Request(*request))
                || state.payments.requests.contains_key(request)
                || ids.len() != lines.len()
                || ids
                    .iter()
                    .any(|l| state.used_ids.contains(UsedId::Line(*l)));
            if taken {
                return Err(FoldError::DuplicateId);
            }
            state.used_ids.insert(UsedId::Request(*request));
            for l in &ids {
                state.used_ids.insert(UsedId::Line(*l));
            }
            let lines = lines
                .iter()
                .map(|l| {
                    (
                        l.line,
                        Line {
                            milestone: l.milestone,
                            requested: l.amount,
                            decision: None,
                            evidence: l.evidence.clone(),
                        },
                    )
                })
                .collect();
            state.payments.requests.insert(
                *request,
                Request {
                    grant: *grant,
                    kind: *kind,
                    lines,
                    status: S::Submitted,
                    submission: None,
                    acceptance: None,
                    approver: None,
                    releaser: None,
                    deliverables: BTreeMap::new(),
                    milestone_acceptance: None,
                },
            );
            Ok(())
        }
        Record::DeliverablesDecided {
            request,
            milestone,
            by,
            outcome,
        } => {
            let r = request_mut(state, *request)?;
            if !matches!(r.status, S::UnderReview | S::Accepted) {
                return Err(FoldError::Inconsistent);
            }
            if !r.milestones().contains(milestone) {
                return Err(FoldError::UnknownEntity);
            }
            if r.milestone_acceptance.is_some() {
                return Err(FoldError::Inconsistent);
            }
            let d = r.deliverables.entry(*milestone).or_default();
            if d.rejected || d.accepted.contains(by) {
                return Err(FoldError::Inconsistent);
            }
            match outcome {
                DeliverableOutcome::Accepted => {
                    d.accepted.insert(*by);
                }
                DeliverableOutcome::ChangesRequested(_) => r.status = S::ChangesRequested,
                DeliverableOutcome::Rejected(_) => d.rejected = true,
            }
            Ok(())
        }
        Record::LineAccepted {
            request,
            line,
            by,
            approved,
            ..
        } => {
            let r = request_mut(state, *request)?;
            if !open_for_review(r.status) {
                return Err(FoldError::Inconsistent);
            }
            let l = r.lines.get_mut(line).ok_or(FoldError::UnknownEntity)?;
            if l.decision.is_some() {
                return Err(FoldError::Inconsistent);
            }
            l.decision = Some((*by, *approved));
            if r.lines.values().all(|l| l.decision.is_some()) {
                let any = r
                    .lines
                    .values()
                    .any(|l| l.decision.is_some_and(|(_, a)| a.amount().minor() > 0));
                r.status = if any { S::Accepted } else { S::Rejected };
            }
            Ok(())
        }
        Record::PaymentChangesRequested { request, .. } => move_status(
            state,
            *request,
            &[S::Submitted, S::UnderReview],
            S::ChangesRequested,
        )
        .map(|_| ()),
        Record::ChecksRecorded {
            request,
            phase,
            results,
            snapshot,
        } => {
            let passed = results.iter().all(|c| c.failure.is_none());
            let r = request_mut(state, *request)?;
            match (phase, r.status) {
                (CheckPhase::Submission, S::Submitted) if passed => {
                    r.status = S::UnderReview;
                    r.submission = Some(*snapshot);
                }
                (CheckPhase::Acceptance, S::UnderReview) if passed => {
                    r.acceptance = Some(*snapshot);
                }
                (CheckPhase::Submission, S::Submitted)
                | (CheckPhase::Acceptance, S::UnderReview) => r.status = S::ChecksFailed,
                _ => return Err(FoldError::Inconsistent),
            }
            Ok(())
        }
        Record::MilestonesAccepted { request, by } => {
            // I-98: the acceptance pins the P-80 that judged it. A policy
            // edit later in the ledger does not reach this request.
            let grant = state
                .payments
                .grant_of(*request)
                .ok_or(FoldError::UnknownEntity)?;
            let needed = p80(state, grant).map_err(|_| FoldError::Inconsistent)?;
            let r = request_mut(state, *request)?;
            if r.status != S::Accepted || r.milestone_acceptance.is_some() {
                return Err(FoldError::Inconsistent);
            }
            r.milestone_acceptance = Some(MilestoneAcceptance { by: *by, needed });
            Ok(())
        }
        Record::PaymentApproved { request, by } => {
            move_status(state, *request, &[S::Accepted], S::PaymentApproved)?.approver = Some(*by);
            Ok(())
        }
        Record::PaymentReleased(x) => {
            move_status(state, x.request, &[S::PaymentApproved], S::Released)?.releaser =
                Some(x.releaser);
            Ok(())
        }
        Record::PaymentConfirmed { request, .. } => {
            move_status(state, *request, &[S::Released], S::Paid).map(|_| ())
        }
        Record::PaymentRequestWithdrawn { request, .. } => move_status(
            state,
            *request,
            &[
                S::Submitted,
                S::ChecksFailed,
                S::UnderReview,
                S::ChangesRequested,
                S::Accepted,
                S::PaymentApproved,
            ],
            S::Withdrawn,
        )
        .map(|_| ()),
        Record::PaymentRequestClosed { request, .. } => {
            let r = request_mut(state, *request)?;
            let blocked =
                matches!(r.status, S::UnderReview | S::Accepted) && r.deliverables_rejected();
            if !matches!(r.status, S::ChecksFailed | S::ChangesRequested) && !blocked {
                return Err(FoldError::Inconsistent);
            }
            r.status = S::Closed;
            Ok(())
        }
        _ => Err(FoldError::Inconsistent),
    }
}

/// The vault questions this lane needs for its contribution to the batch of
/// a command that another lane owns. It asks none.
pub(crate) fn contribute_queries(
    state: &State,
    cmd: &Command,
    ctx: &Ctx,
) -> Result<Vec<Query>, Refusal> {
    let _ = (state, cmd, ctx);
    Ok(Vec::new())
}

/// The records this lane adds to the batch of a command that another lane
/// owns (`crate::engine` module docs). The payment lane adds none in M2.
pub(crate) fn contribute(
    state: &State,
    cmd: &Command,
    ctx: &Ctx,
    answers: &Answers,
    batch: &[Record],
) -> Result<Vec<Record>, Refusal> {
    let _ = (state, cmd, ctx, answers, batch);
    Ok(Vec::new())
}

/// The policy whose P-77 governs a binding action of this lane through MCP
/// (R-MC-05, `crate::engine::PolicyScope`): the frozen policy of the
/// grant's creation call.
pub(crate) fn governing_policy(state: &State, cmd: &Command) -> Result<PolicyScope, Refusal> {
    let grant = match cmd {
        Command::RequestPayment { grant, .. } => *grant,
        Command::AcceptLine { request, .. }
        | Command::ApprovePayment { request }
        | Command::ReleasePayment { request, .. }
        | Command::RecordChecks { request, .. }
        | Command::ConfirmPaid { request }
        | Command::WithdrawPaymentRequest { request }
        | Command::RequestPaymentChanges { request, .. }
        | Command::DecideDeliverables { request, .. }
        | Command::AcceptMilestones { request }
        | Command::ClosePaymentRequest { request, .. } => request_of(state, *request)?.grant,
        _ => return Err(wrong_state()),
    };
    crate::grant::call_scope(state, grant)
}

// ---------------------------------------------------------------------------
// Read view of a grant's milestones (M5 reads follow-up, R-PR-07, I-58)
// ---------------------------------------------------------------------------

/// One milestone of a grant's plan with its money, as the payment form
/// shows it (M5 design section 5, R-PR-07). Every sum is the cell's
/// (ADR-006), folded the way the I-58 check folds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MilestoneFunds {
    /// The milestone.
    pub milestone: MilestoneId,
    /// Its amount in the plan.
    pub amount: PosAmount,
    /// Its due date.
    pub due: Timestamp,
    /// What RELEASED and PAID requests hold on it.
    pub paid: NonNegAmount,
    /// What pending requests hold on it (I-58).
    pub pending: NonNegAmount,
    /// What a new request may still claim: the amount less paid and
    /// pending. Zero once the milestone is closed (NOTE 12) and outside
    /// IN_EXECUTION, where the check refuses every request.
    pub available: NonNegAmount,
    /// Whether the programme manager closed it (NOTE 12).
    pub closed: bool,
}

/// The plan of a grant and its milestones, in plan order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantMilestones {
    /// The plan of the effective contract version, else the agreed plan
    /// of the current amount determination (R-NG-03).
    pub plan: crate::id::PlanVersionId,
    /// Its milestones.
    pub milestones: Vec<MilestoneFunds>,
}

/// The milestones of `grant` with what is paid, pending and available on
/// each, or `None` before an amount determination names a plan. It reads
/// the projection only. `available` is the exact edge of the I-58 check
/// of a new request: one cent more is refused.
pub fn grant_milestones(state: &State, grant: ProposalId) -> Option<GrantMilestones> {
    let plan = state
        .money
        .contract_plan(grant)
        .or_else(|| state.money.determined(grant).map(|(p, _)| p))?;
    let p = crate::proposal::intake::plan(state, plan)?;
    let open = crate::proposal::intake::proposal_state(state, grant) == Some(StateTag::InExecution);
    let held = |milestone: MilestoneId, pick: fn(RequestStatus) -> bool| {
        state
            .payments
            .of(grant)
            .filter(|r| pick(r.status))
            .flat_map(|r| r.lines.values())
            .filter(|l| l.milestone == milestone)
            .filter_map(Line::holds)
            .fold(None, |acc, a| add_opt(acc, Some(a)))
    };
    let milestones = p
        .tasks
        .iter()
        .flat_map(|t| t.milestones.iter())
        .filter_map(|m| {
            let zero =
                NonNegAmount::new(fstp_money::Amount::zero(m.amount.amount().currency())).ok()?;
            let paid = held(m.id, RequestStatus::paid).unwrap_or(zero);
            let pending = held(m.id, RequestStatus::pending).unwrap_or(zero);
            let closed = state.money.milestone_closed(grant, m.id);
            let whole = NonNegAmount::new(m.amount.amount()).ok()?;
            let available = if closed || !open {
                zero
            } else {
                add_opt(Some(paid), Some(pending))
                    .and_then(|used| crate::grant::sub(whole, used))
                    .unwrap_or(zero)
            };
            Some(MilestoneFunds {
                milestone: m.id,
                amount: m.amount,
                due: m.due,
                paid,
                pending,
                available,
                closed,
            })
        })
        .collect();
    Some(GrantMilestones { plan, milestones })
}

// ---------------------------------------------------------------------------
// Reads of the checks runner (lane m10/checks-runner, I-32, R-PR-02)
// ---------------------------------------------------------------------------

/// Each request that awaits a run of the automated checks, with the phase
/// of that run, in request id order (I-32, M5 design section 4.2). A
/// request in SUBMITTED awaits its submission run. A request in
/// UNDER_REVIEW without a passed acceptance run awaits its acceptance run.
/// Every other request awaits nothing.
pub fn awaiting_checks(state: &State) -> Vec<(RequestId, CheckPhase)> {
    state
        .payments
        .requests
        .iter()
        .filter_map(|(id, r)| match r.status {
            RequestStatus::Submitted => Some((*id, CheckPhase::Submission)),
            RequestStatus::UnderReview if r.acceptance.is_none() => {
                Some((*id, CheckPhase::Acceptance))
            }
            _ => None,
        })
        .collect()
}

/// One line as the checks runner judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckLine {
    /// The line.
    pub line: LineId,
    /// The milestone it claims.
    pub milestone: MilestoneId,
    /// The requested amount.
    pub amount: PosAmount,
    /// The evidence as the lead gave it (P-34).
    pub evidence: LineEvidence,
}

/// What the checks runner reads of one request that awaits a run
/// (`payment-requests.md` "Automated checks", I-31, I-58, I-59, P-26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChecksInput {
    /// The request.
    pub request: RequestId,
    /// Its grant.
    pub grant: ProposalId,
    /// The phase of the run it awaits.
    pub phase: CheckPhase,
    /// Its lines, in line id order.
    pub lines: Vec<CheckLine>,
    /// Per milestone of the effective contract plan: its amount less what
    /// every other request holds on it, paid or pending. Zero once the
    /// programme manager closed it (NOTE 12).
    pub available: BTreeMap<MilestoneId, NonNegAmount>,
    /// The contract amount: the granted total of the effective version.
    pub contract_total: NonNegAmount,
    /// What every other request of the grant holds, paid or pending.
    /// `None` when nothing.
    pub claimed_elsewhere: Option<NonNegAmount>,
    /// The P-26 of the grant's call.
    pub licences: crate::policy::LicenceSet,
}

/// The input of the run that `request` awaits, or `None` when it awaits
/// none or the grant has no effective contract plan or no frozen policy.
pub fn checks_input(state: &State, request: RequestId) -> Option<ChecksInput> {
    let phase = awaiting_checks(state)
        .into_iter()
        .find(|(r, _)| *r == request)
        .map(|(_, p)| p)?;
    let r = state.payments.requests.get(&request)?;
    let grant = r.grant;
    let contract = crate::grant::contract_milestones(state, grant)?;
    let available = contract
        .iter()
        .map(|(m, amount, _)| {
            let whole = NonNegAmount::new(amount.amount()).ok()?;
            let zero =
                NonNegAmount::new(fstp_money::Amount::zero(amount.amount().currency())).ok()?;
            let left = if state.money.milestone_closed(grant, *m) {
                zero
            } else {
                match used_except(state, grant, *m, Some(request)) {
                    None => whole,
                    Some(used) => crate::grant::sub(whole, used).unwrap_or(zero),
                }
            };
            Some((*m, left))
        })
        .collect::<Option<BTreeMap<_, _>>>()?;
    let claimed_elsewhere = state
        .payments
        .requests
        .iter()
        .filter(|(id, x)| x.grant == grant && **id != request)
        .map(|(_, x)| x)
        .filter(|x| x.status.paid() || x.status.pending())
        .flat_map(|x| x.lines.values())
        .filter_map(Line::holds)
        .fold(None, |acc, a| add_opt(acc, Some(a)));
    let licences = crate::assignment::governing_values(state, grant)
        .ok()?
        .p26
        .clone();
    Some(ChecksInput {
        request,
        grant,
        phase,
        lines: r
            .lines
            .iter()
            .map(|(id, l)| CheckLine {
                line: *id,
                milestone: l.milestone,
                amount: l.requested,
                evidence: l.evidence.clone(),
            })
            .collect(),
        available,
        contract_total: state.money.granted(grant)?,
        claimed_elsewhere,
        licences,
    })
}
