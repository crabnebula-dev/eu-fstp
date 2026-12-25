//! The two-operator check of destructive control-plane jobs (ADR-011
//! "Two-operator approval", R-SW-02). Lane m3/erase-cell.
//!
//! A destructive job runs only with approvals of two distinct staff
//! members over its digest. The requester holds one of them. Each
//! approval lives [`APPROVAL_LIFETIME_SECS`], and a job that runs
//! consumes every approval of its digest.
//!
//! [`ApprovalBook`] is the pure state. It counts approvals by staff
//! member, never by session or credential, so one person never stands for
//! both. [`crate::operator::OperatorLogin`] feeds it: each approval is a
//! passkey assertion with user verification, over a challenge that binds
//! the job digest, from the session's own staff member. That assertion is
//! the approver's fresh step-up for the job.
//!
//! Every approval, refused request, custody call, erasure step and run is
//! logged in the book, with the job digest and staff references only.
//! The book reports each change as a [`BookChange`], and
//! [`crate::jobstore`] writes the changes to the `cp` database, so a
//! restart keeps the log, the admitted jobs and the open approvals
//! (ADR-012 "Decisions of 2026-12-21" item 8; ADR-011 record of
//! 2026-12-21).
//!
//! # Batch approvals (ADR-004 "Decided by Daniel, 2026-11-15 (late)")
//!
//! An erasure runs one `erase-cell` job and four agent drops. Each of the
//! two operators approves them once, with a passkey assertion over
//! [`batch_challenge`], which binds the list of all their digests
//! ([`ApprovalBatch`]). The book then admits each job of the batch once on
//! that approval ([`ApprovalBook::approve_batch`]). The two-operator rule
//! is unchanged: each job still needs approvals of two distinct staff
//! members, the requester's among them. The evidence of a batch approval
//! carries the batch, so the agent checks that the job's digest is in it.
//!
//! # The agent's own check (ADR-011, lane m3/erase-cell-2)
//!
//! `fstp-pgagent` checks both approvals of a destructive job again
//! itself ([`AgentApprovals`]). The book keeps each approval's evidence:
//! the passkey assertion, the 32 random octets of its challenge and the
//! time the challenge was drawn ([`ApprovalEvidence`]). An approved agent
//! job carries both. The agent recomputes the job digest from its own
//! cluster id and the job, then the challenge from that digest
//! ([`approval_challenge`]), and verifies each assertion against the staff
//! passkeys pinned in its own configuration. So an approval count read
//! from the `cp` database never stands in for the approvals.

use std::collections::BTreeMap;

use fstp_cp_proto::{CellId, StaffRef};
use fstp_webauthn::{AssertionExpect, AssertionResponse, RelyingParty, StoredCredential};

use crate::ControlError;
use crate::api::{CpApiRequest, encode_cp_api};
use crate::erase::ErasureStep;
use crate::operator::{CHALLENGE_LIFETIME_SECS, StaffCredential};
use crate::pgagent::{PgagentJob, VerifiedJob, encode_pgagent_job};
use crate::placement::ClusterId;

/// How long an approval counts, in seconds, from its assertion. Interim,
/// pending Daniel: ADR-011 proposes 5 minutes.
pub const APPROVAL_LIFETIME_SECS: i64 = 300;

/// The most approvals the book holds at once. Older ones go first.
pub const MAX_APPROVALS: usize = 1024;

/// The domain label of a job digest.
const DIGEST_LABEL: &[u8] = b"fstp-cp-job-v1";

/// The job kind octet of `erase-cell`.
const KIND_ERASE_CELL: u8 = 1;
/// The job kind octet of a `fstp-pgagent` job.
const KIND_PGAGENT: u8 = 2;
/// The job kind octet of `declare-restore` (lane m10/saas-declare).
const KIND_DECLARE_RESTORE: u8 = 3;

/// The SHA-256 digest of a destructive job (ADR-011: "The digest covers
/// the job kind, the cluster and every argument").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobDigest(pub [u8; 32]);

/// A destructive `fstp-pgagent` job on one cluster. Only
/// [`DestructiveJob::pgagent`] makes one, so it is always destructive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentJob {
    cluster: ClusterId,
    job: PgagentJob,
    frame: Vec<u8>,
}

impl AgentJob {
    /// The cluster.
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The job.
    pub fn job(&self) -> &PgagentJob {
        &self.job
    }
}

/// A job that needs two operators (ADR-011 job table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestructiveJob {
    /// `erase-cell` (R-SW-02, design section 3.7).
    EraseCell {
        /// The cell.
        cell: CellId,
    },
    /// A destructive `fstp-pgagent` job.
    Pgagent(AgentJob),
    /// `declare-restore`: one chain's restore declaration at the witness
    /// (ADR-012 record of lane m10/saas-declare).
    DeclareRestore {
        /// The cell.
        cell: CellId,
        /// The chain.
        chain: fstp_audit::ChainId,
        /// The head the restored chain resumes from: its row and link.
        head: (u64, [u8; 32]),
        /// The job id that the declaration names.
        job: [u8; 16],
    },
}

impl DestructiveJob {
    /// The job kind.
    pub fn kind(&self) -> JobKind {
        match self {
            DestructiveJob::EraseCell { .. } => JobKind::EraseCell,
            DestructiveJob::Pgagent(_) => JobKind::Pgagent,
            DestructiveJob::DeclareRestore { .. } => JobKind::DeclareRestore,
        }
    }

    /// The cluster of an agent job.
    pub fn cluster(&self) -> Option<ClusterId> {
        match self {
            DestructiveJob::Pgagent(a) => Some(a.cluster),
            DestructiveJob::EraseCell { .. } | DestructiveJob::DeclareRestore { .. } => None,
        }
    }

    /// The cell of a cell erasure or a restore declaration.
    pub fn cell(&self) -> Option<CellId> {
        match self {
            DestructiveJob::EraseCell { cell } | DestructiveJob::DeclareRestore { cell, .. } => {
                Some(*cell)
            }
            DestructiveJob::Pgagent(_) => None,
        }
    }

    /// The destructive agent job `job` on `cluster`.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] for a job the ADR-011 table does not mark
    /// destructive, which one operator with a step-up runs.
    pub fn pgagent(cluster: ClusterId, job: PgagentJob) -> Result<DestructiveJob, ControlError> {
        if !job.is_destructive() {
            return Err(ControlError::Job("not destructive"));
        }
        let frame = encode_pgagent_job(&job)?;
        Ok(DestructiveJob::Pgagent(AgentJob {
            cluster,
            job,
            frame,
        }))
    }
}

/// The digest of `job`: SHA-256 over the label, a zero octet, the kind
/// octet and the job's canonical bytes. Each encoding has one spelling.
pub fn job_digest(job: &DestructiveJob) -> JobDigest {
    let mut m = DIGEST_LABEL.to_vec();
    m.push(0);
    match job {
        DestructiveJob::EraseCell { cell } => {
            m.push(KIND_ERASE_CELL);
            m.extend_from_slice(&encode_cp_api(&CpApiRequest::EraseCell { cell: *cell }));
        }
        DestructiveJob::Pgagent(a) => {
            m.push(KIND_PGAGENT);
            m.extend_from_slice(&a.cluster.0);
            m.extend_from_slice(&a.frame);
        }
        DestructiveJob::DeclareRestore {
            cell,
            chain,
            head,
            job,
        } => {
            m.push(KIND_DECLARE_RESTORE);
            m.extend_from_slice(&encode_cp_api(&CpApiRequest::DeclareRestore {
                cell: *cell,
                chain: *chain,
                head_n: head.0,
                head_link: head.1,
                job: *job,
            }));
        }
    }
    JobDigest(fstp_crypto::sha256(&m))
}

/// The domain label of an approval challenge. Version 2 binds the time
/// the challenge was drawn, so `fstp-pgagent` can bound an approval's age
/// itself.
const APPROVAL_LABEL: &[u8] = b"fstp-cp-approval-v2";

/// The challenge of an approval: SHA-256 over the label, the job digest,
/// the time the challenge was drawn as a big-endian `i64`, and 32 random
/// octets. The assertion over it binds the job and that time.
pub fn approval_challenge(digest: JobDigest, issued_at: i64, nonce: &[u8; 32]) -> [u8; 32] {
    let mut m = APPROVAL_LABEL.to_vec();
    m.extend_from_slice(&digest.0);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m.extend_from_slice(nonce);
    fstp_crypto::sha256(&m)
}

// ---------------------------------------------------------------------------
// Batch approvals (ADR-004 "Decided by Daniel, 2026-11-15 (late)": one
// batch approval per operator per erasure). Lane m3/erase-prod.

/// The most job digests one batch approval covers.
pub const MAX_BATCH: usize = 16;

/// The domain label of a batch digest.
const BATCH_LABEL: &[u8] = b"fstp-cp-batch-v1";

/// The domain label of a batch approval challenge.
const BATCH_APPROVAL_LABEL: &[u8] = b"fstp-cp-batch-approval-v1";

/// The list of job digests that one approval covers: every job of one
/// erasure. Each of the two operators approves the list once, with a
/// passkey, and the assertion signs the list through its challenge
/// ([`batch_challenge`]). Only [`ApprovalBatch::new`] makes one, so a
/// batch holds 1 to [`MAX_BATCH`] distinct digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalBatch(Vec<JobDigest>);

impl ApprovalBatch {
    /// The batch of `digests`, in their order.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] for no digest, more than [`MAX_BATCH`], or a
    /// digest listed twice.
    pub fn new(digests: Vec<JobDigest>) -> Result<ApprovalBatch, ControlError> {
        if digests.is_empty() || digests.len() > MAX_BATCH {
            return Err(ControlError::Job("batch size"));
        }
        for (i, d) in digests.iter().enumerate() {
            if digests.iter().skip(i.saturating_add(1)).any(|e| e == d) {
                return Err(ControlError::Job("a job listed twice in a batch"));
            }
        }
        Ok(ApprovalBatch(digests))
    }

    /// The batch of `jobs`' digests, in their order.
    ///
    /// # Errors
    ///
    /// As [`ApprovalBatch::new`].
    pub fn of(jobs: &[DestructiveJob]) -> Result<ApprovalBatch, ControlError> {
        ApprovalBatch::new(jobs.iter().map(job_digest).collect())
    }

    /// The job digests, in their order.
    pub fn digests(&self) -> &[JobDigest] {
        &self.0
    }

    /// Whether the batch covers `digest`.
    pub fn contains(&self, digest: JobDigest) -> bool {
        self.0.contains(&digest)
    }

    /// Whether the batch covers exactly the digests of `other`, in any
    /// order.
    pub fn same_jobs(&self, other: &ApprovalBatch) -> bool {
        self.0.len() == other.0.len() && self.0.iter().all(|d| other.contains(*d))
    }

    /// The batch digest: SHA-256 over the label, a zero octet, the count
    /// as one octet and each job digest in order. One spelling per list.
    pub fn digest(&self) -> [u8; 32] {
        let mut m = BATCH_LABEL.to_vec();
        m.push(0);
        m.push(u8::try_from(self.0.len()).unwrap_or(u8::MAX));
        for d in &self.0 {
            m.extend_from_slice(&d.0);
        }
        fstp_crypto::sha256(&m)
    }
}

/// The challenge of a batch approval: SHA-256 over its own label, the
/// batch digest, the time the challenge was drawn as a big-endian `i64`,
/// and 32 random octets. The assertion over it signs the whole list.
pub fn batch_challenge(batch: &ApprovalBatch, issued_at: i64, nonce: &[u8; 32]) -> [u8; 32] {
    let mut m = BATCH_APPROVAL_LABEL.to_vec();
    m.extend_from_slice(&batch.digest());
    m.extend_from_slice(&issued_at.to_be_bytes());
    m.extend_from_slice(nonce);
    fstp_crypto::sha256(&m)
}

/// What an approver signed: the time the challenge was drawn, its random
/// octets and the passkey assertion over [`approval_challenge`], or over
/// [`batch_challenge`] for a batch approval. The agent checks it again
/// ([`AgentApprovals`]). It names no staff member: the agent finds the
/// member from the credential id among its own pinned passkeys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalEvidence {
    /// When the challenge was drawn, in seconds.
    pub issued_at: i64,
    /// The random octets of the challenge.
    pub nonce: [u8; 32],
    /// The batch the approval covers, or `None` for an approval of one
    /// job.
    pub batch: Option<ApprovalBatch>,
    /// The passkey assertion with user verification.
    pub assertion: AssertionResponse,
}

impl ApprovalEvidence {
    /// The challenge this evidence answers as an approval of the job
    /// `digest`, or `None` when its batch does not cover that job.
    pub fn challenge_for(&self, digest: JobDigest) -> Option<[u8; 32]> {
        match &self.batch {
            None => Some(approval_challenge(digest, self.issued_at, &self.nonce)),
            Some(b) if b.contains(digest) => Some(batch_challenge(b, self.issued_at, &self.nonce)),
            Some(_) => None,
        }
    }
}

/// One logged event of the book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalEvent {
    /// A staff member approved a job.
    Approved {
        /// The job.
        digest: JobDigest,
        /// The approver.
        staff: StaffRef,
        /// When, in seconds.
        at: i64,
    },
    /// A staff member approved a batch of jobs once (ADR-004, 2026-11-15
    /// late).
    ApprovedBatch {
        /// The batch digest ([`ApprovalBatch::digest`]).
        batch: [u8; 32],
        /// How many jobs the batch covers.
        jobs: u8,
        /// The approver.
        staff: StaffRef,
        /// When, in seconds.
        at: i64,
    },
    /// A request to run a job was refused for want of approvals.
    Refused {
        /// The job.
        digest: JobDigest,
        /// The staff member who asked.
        requester: StaffRef,
        /// When, in seconds.
        at: i64,
    },
    /// A job was admitted to run.
    Ran {
        /// The job.
        digest: JobDigest,
        /// The requester, then the second approver.
        approvers: [StaffRef; 2],
        /// When, in seconds.
        at: i64,
    },
    /// The job made a custody call (ADR-004 "Reconciliation"). Logged
    /// before the call.
    CustodyCall {
        /// The job.
        digest: JobDigest,
        /// The request id of the call.
        request: [u8; 16],
        /// When, in seconds.
        at: i64,
    },
    /// A step of an admitted cell erasure finished (design section 3.7).
    /// Logged after the step.
    Step {
        /// The `erase-cell` job.
        digest: JobDigest,
        /// The step.
        step: ErasureStep,
        /// When, in seconds.
        at: i64,
    },
}

/// A job that two distinct staff members approved, admitted to run. Only
/// [`ApprovalBook::take`] makes one.
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovedJob {
    job: DestructiveJob,
    digest: JobDigest,
    approvers: [StaffRef; 2],
    at: i64,
    evidence: Option<Box<[ApprovalEvidence; 2]>>,
}

impl ApprovedJob {
    /// The job.
    pub fn job(&self) -> &DestructiveJob {
        &self.job
    }

    /// The job digest.
    pub fn digest(&self) -> JobDigest {
        self.digest
    }

    /// The requester, then the second approver. Never equal.
    pub fn approvers(&self) -> [StaffRef; 2] {
        self.approvers
    }

    /// When the job was admitted, in seconds.
    pub fn at(&self) -> i64 {
        self.at
    }

    /// The evidence of both approvals, the requester's first, when both
    /// came through a passkey ceremony
    /// ([`ApprovalBook::approve_with_evidence`]). A destructive agent job
    /// is sent only with it, since the agent checks it again.
    pub fn evidence(&self) -> Option<&[ApprovalEvidence; 2]> {
        self.evidence.as_deref()
    }
}

/// The kind of a destructive job: the kind octet of its digest, and the
/// `kind` of its `cp.job` row (ADR-011).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JobKind {
    /// `erase-cell`.
    EraseCell,
    /// A destructive `fstp-pgagent` job.
    Pgagent,
    /// `declare-restore`.
    DeclareRestore,
}

impl JobKind {
    /// The kind octet, 1 to 3.
    pub const fn code(self) -> u8 {
        match self {
            JobKind::EraseCell => KIND_ERASE_CELL,
            JobKind::Pgagent => KIND_PGAGENT,
            JobKind::DeclareRestore => KIND_DECLARE_RESTORE,
        }
    }

    /// The kind of the octet `code`, if any.
    pub const fn from_code(code: u8) -> Option<JobKind> {
        match code {
            KIND_ERASE_CELL => Some(JobKind::EraseCell),
            KIND_PGAGENT => Some(JobKind::Pgagent),
            KIND_DECLARE_RESTORE => Some(JobKind::DeclareRestore),
            _ => None,
        }
    }
}

/// An admitted job, as its `cp.job` row records it (ADR-011, ADR-012
/// "Decisions of 2026-12-21" item 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRecord {
    /// A random id of the admission.
    pub id: [u8; 16],
    /// The job digest.
    pub digest: JobDigest,
    /// The job kind.
    pub kind: JobKind,
    /// The cluster of an agent job.
    pub cluster: Option<ClusterId>,
    /// The cell of a cell erasure or a restore declaration.
    pub cell: Option<CellId>,
    /// The requester, then the second approver.
    pub approvers: [StaffRef; 2],
    /// When the job was admitted, in seconds.
    pub at: i64,
}

/// An approval that still admits a job: one job, or the jobs of a batch
/// that have not run yet. A restart keeps it through
/// [`ApprovalBook::restored`] (ADR-012 "Decisions of 2026-12-21" item 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenApproval {
    /// A random id of the approval.
    pub id: [u8; 16],
    /// The digests of the jobs it still admits.
    pub open: Vec<JobDigest>,
    /// The approver.
    pub staff: StaffRef,
    /// When the approval was given, in seconds.
    pub at: i64,
    /// What the approver signed, when the approval came through a passkey
    /// ceremony.
    pub evidence: Option<ApprovalEvidence>,
}

/// One change of the book, in the order it happened. A store writes the
/// changes before the caller acts on the result, so a restart keeps the
/// open approvals and the record of every job (ADR-012 "Decisions of
/// 2026-12-21" item 8, decided by Daniel on 2026-12-21, option c).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookChange {
    /// A new open approval.
    Approved(OpenApproval),
    /// An approval admitted the job `digest` and no longer admits it.
    Spent {
        /// The approval.
        approval: [u8; 16],
        /// The job.
        digest: JobDigest,
    },
    /// The book dropped its oldest approval to stay within
    /// [`MAX_APPROVALS`].
    Dropped([u8; 16]),
    /// A job was admitted.
    Admitted(JobRecord),
    /// An event of the log.
    Logged(ApprovalEvent),
}

/// The approvals that wait for their job, the log since the start, and
/// the changes not yet taken by a store.
#[derive(Debug, Default)]
pub struct ApprovalBook {
    open: Vec<OpenApproval>,
    log: Vec<ApprovalEvent>,
    changes: Vec<BookChange>,
}

fn random_id() -> Result<[u8; 16], ControlError> {
    fstp_crypto::random_array().map_err(|_| ControlError::Job("no random id"))
}

fn fresh(at: i64, now: i64) -> bool {
    now >= at && now.saturating_sub(at) <= APPROVAL_LIFETIME_SECS
}

impl ApprovalBook {
    /// Records that `staff` approved `job` at `at`. The caller has
    /// verified the approver's passkey assertion over the job digest.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] when no random id for the approval can be
    /// drawn.
    pub fn approve(
        &mut self,
        staff: StaffRef,
        job: &DestructiveJob,
        at: i64,
    ) -> Result<(), ControlError> {
        self.record(staff, job, at, None)
    }

    /// As [`Self::approve`], and keeps the approval's evidence, so an
    /// approved agent job can carry it to `fstp-pgagent`.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] when no random id for the approval can be
    /// drawn.
    pub fn approve_with_evidence(
        &mut self,
        staff: StaffRef,
        job: &DestructiveJob,
        at: i64,
        evidence: ApprovalEvidence,
    ) -> Result<(), ControlError> {
        self.record(staff, job, at, Some(evidence))
    }

    fn record(
        &mut self,
        staff: StaffRef,
        job: &DestructiveJob,
        at: i64,
        evidence: Option<ApprovalEvidence>,
    ) -> Result<(), ControlError> {
        let digest = job_digest(job);
        self.open_approval(OpenApproval {
            id: random_id()?,
            open: vec![digest],
            staff,
            at,
            evidence,
        });
        self.logged(ApprovalEvent::Approved { digest, staff, at });
        Ok(())
    }

    /// Records that `staff` approved every job of `batch` at `at`, once,
    /// with `evidence` over [`batch_challenge`] (ADR-004, 2026-11-15
    /// late). Each job of the batch then runs on this approval once.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] when `evidence` is not over `batch`.
    pub fn approve_batch(
        &mut self,
        staff: StaffRef,
        batch: &ApprovalBatch,
        at: i64,
        evidence: ApprovalEvidence,
    ) -> Result<(), ControlError> {
        if evidence.batch.as_ref() != Some(batch) {
            return Err(ControlError::Job("evidence of another batch"));
        }
        self.open_approval(OpenApproval {
            id: random_id()?,
            open: batch.digests().to_vec(),
            staff,
            at,
            evidence: Some(evidence),
        });
        self.logged(ApprovalEvent::ApprovedBatch {
            batch: batch.digest(),
            jobs: u8::try_from(batch.digests().len()).unwrap_or(u8::MAX),
            staff,
            at,
        });
        Ok(())
    }

    /// Admits `job` for `requester` at `now`, and consumes every approval
    /// of its digest.
    ///
    /// # Errors
    ///
    /// [`ControlError::ApprovalRequired`] unless the requester and a
    /// second, distinct staff member each hold a fresh approval of the
    /// digest. A refusal consumes nothing.
    /// [`ControlError::Job`] when no random id for the job record can be
    /// drawn; that consumes nothing either.
    pub fn take(
        &mut self,
        requester: StaffRef,
        job: &DestructiveJob,
        now: i64,
    ) -> Result<ApprovedJob, ControlError> {
        let digest = job_digest(job);
        let counted: Vec<&OpenApproval> = self
            .open
            .iter()
            .filter(|a| a.open.contains(&digest) && fresh(a.at, now))
            .collect();
        let own = counted.iter().any(|a| a.staff == requester);
        let second = counted
            .iter()
            .find(|a| a.staff != requester)
            .map(|a| a.staff);
        match (own, second) {
            (true, Some(other)) => {
                // The newest fresh evidence of each approver.
                let evidence_of = |s: StaffRef| {
                    counted
                        .iter()
                        .rev()
                        .find_map(|a| a.evidence.as_ref().filter(|_| a.staff == s))
                        .cloned()
                };
                let evidence = match (evidence_of(requester), evidence_of(other)) {
                    (Some(a), Some(b)) => Some(Box::new([a, b])),
                    _ => None,
                };
                let id = random_id()?;
                // Each approval admits this job once. A batch approval
                // stays for the batch's other jobs.
                for a in &mut self.open {
                    if a.open.contains(&digest) {
                        a.open.retain(|d| *d != digest);
                        self.changes.push(BookChange::Spent {
                            approval: a.id,
                            digest,
                        });
                    }
                }
                self.open.retain(|a| !a.open.is_empty());
                let approvers = [requester, other];
                self.changes.push(BookChange::Admitted(JobRecord {
                    id,
                    digest,
                    kind: job.kind(),
                    cluster: job.cluster(),
                    cell: job.cell(),
                    approvers,
                    at: now,
                }));
                self.logged(ApprovalEvent::Ran {
                    digest,
                    approvers,
                    at: now,
                });
                Ok(ApprovedJob {
                    job: job.clone(),
                    digest,
                    approvers,
                    at: now,
                    evidence,
                })
            }
            _ => {
                self.logged(ApprovalEvent::Refused {
                    digest,
                    requester,
                    at: now,
                });
                Err(ControlError::ApprovalRequired)
            }
        }
    }

    /// Logs a custody call of an admitted job, before the call.
    pub fn log_custody_call(&mut self, job: &ApprovedJob, request: [u8; 16], at: i64) {
        self.logged(ApprovalEvent::CustodyCall {
            digest: job.digest,
            request,
            at,
        });
    }

    /// Logs a finished step of an admitted cell erasure.
    pub fn log_step(&mut self, job: &ApprovedJob, step: ErasureStep, at: i64) {
        self.logged(ApprovalEvent::Step {
            digest: job.digest,
            step,
            at,
        });
    }

    /// The log since this book was made, oldest first. A store keeps the
    /// log of earlier runs ([`BookChange::Logged`]).
    pub fn log(&self) -> &[ApprovalEvent] {
        &self.log
    }

    /// The approvals that still admit a job, oldest first.
    pub fn open_approvals(&self) -> &[OpenApproval] {
        &self.open
    }

    /// Takes the changes made since the last call, oldest first. The
    /// caller writes them before it acts on the results that made them.
    pub fn take_changes(&mut self) -> Vec<BookChange> {
        std::mem::take(&mut self.changes)
    }

    /// The book after a restart: the approvals of `open` that are fresh at
    /// `now` and still admit a job, the newest [`MAX_APPROVALS`] of them,
    /// oldest first (ADR-012 "Decisions of 2026-12-21" item 8). An
    /// approval whose batch evidence does not cover each digest it admits
    /// is left out. The log and the changes start empty.
    pub fn restored(mut open: Vec<OpenApproval>, now: i64) -> ApprovalBook {
        open.retain(|a| {
            fresh(a.at, now)
                && !a.open.is_empty()
                && a.evidence
                    .as_ref()
                    .is_none_or(|e| a.open.iter().all(|d| e.challenge_for(*d).is_some()))
        });
        open.sort_by_key(|a| a.at);
        let extra = open.len().saturating_sub(MAX_APPROVALS);
        open.drain(..extra);
        ApprovalBook {
            open,
            log: Vec::new(),
            changes: Vec::new(),
        }
    }

    fn open_approval(&mut self, a: OpenApproval) {
        if self.open.len() >= MAX_APPROVALS {
            let dropped = self.open.remove(0);
            self.changes.push(BookChange::Dropped(dropped.id));
        }
        self.changes.push(BookChange::Approved(a.clone()));
        self.open.push(a);
    }

    fn logged(&mut self, e: ApprovalEvent) {
        self.changes.push(BookChange::Logged(e.clone()));
        self.log.push(e);
    }
}

// ---------------------------------------------------------------------------
// The agent's own check (ADR-011 "fstp-pgagent checks both approvals again
// itself, against a staff key set pinned at its installation").

/// How far ahead of the agent's clock a challenge's time may lie, in
/// seconds. Interim, pending Daniel.
pub const AGENT_CLOCK_SKEW_SECS: i64 = 60;

/// How old a challenge may be when the agent checks its approval, in
/// seconds: the challenge lifetime, in which the approver answers, and
/// then the approval lifetime. Interim, pending Daniel.
pub const AGENT_APPROVAL_WINDOW_SECS: i64 = CHALLENGE_LIFETIME_SECS + APPROVAL_LIFETIME_SECS;

/// The most spent challenges the agent remembers. A check that would
/// exceed it is refused, so the agent never forgets a spent challenge
/// inside its window.
pub const AGENT_MAX_SPENT: usize = 4096;

/// The approvers an agent trusts, pinned in its configuration at
/// installation (ADR-011). A change to them is itself a destructive job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedApprovers {
    /// The agent's own cluster, which every job digest it checks covers.
    pub cluster: ClusterId,
    /// The control-plane host, the relying party of staff passkeys.
    pub operator_host: String,
    /// The pinned staff passkeys.
    pub staff: Vec<StaffCredential>,
}

/// The agent's check of a destructive job's two approvals.
///
/// [`AgentApprovals::verify`] recomputes the digest from the agent's own
/// cluster and the job, the challenge from the digest and the evidence,
/// and verifies each assertion with user verification against the pinned
/// passkeys. Two distinct staff members must approve. An approval admits
/// each job once: the agent remembers the challenge and the job while
/// the challenge can still be fresh. A batch approval (ADR-004,
/// 2026-11-15 late) admits only a job its batch lists, so both drops of
/// one erasure on this agent run on the same two approvals.
///
/// Interim, pending Daniel: the agent keeps no sign counts, since one
/// staff member's approvals of several jobs may arrive in any order.
/// `fstp-control` keeps them. The spent challenges live in memory, so a
/// restarted agent could run a job again within the window. Every
/// destructive job is idempotent, so that repeats the approved effect
/// only.
#[derive(Debug)]
pub struct AgentApprovals {
    cluster: ClusterId,
    rp: RelyingParty,
    staff: Vec<StaffCredential>,
    /// Each spent approval as its challenge and the job it admitted. A
    /// batch approval admits each job of its batch once.
    spent: BTreeMap<([u8; 32], JobDigest), i64>,
}

impl AgentApprovals {
    /// The check for `pinned`.
    ///
    /// # Errors
    ///
    /// [`ControlError::Config`] for an operator host that is no relying
    /// party host, for no pinned passkey, or for a credential id pinned
    /// twice.
    pub fn new(pinned: &PinnedApprovers) -> Result<AgentApprovals, ControlError> {
        let rp = RelyingParty::new(&pinned.operator_host)
            .map_err(|_| ControlError::Config("operator_host"))?;
        if pinned.staff.is_empty() {
            return Err(ControlError::Config("staff"));
        }
        for (i, s) in pinned.staff.iter().enumerate() {
            if pinned
                .staff
                .iter()
                .skip(i.saturating_add(1))
                .any(|t| t.credential_id == s.credential_id)
            {
                return Err(ControlError::Config("staff"));
            }
        }
        Ok(AgentApprovals {
            cluster: pinned.cluster,
            rp,
            staff: pinned.staff.clone(),
            spent: BTreeMap::new(),
        })
    }

    /// The staff member whose pinned passkey made `e` over `digest`.
    fn approver(&self, digest: JobDigest, e: &ApprovalEvidence) -> Option<StaffRef> {
        let challenge = e.challenge_for(digest)?;
        let cred = self
            .staff
            .iter()
            .find(|s| s.credential_id == e.assertion.credential_id)?;
        let stored = StoredCredential {
            id: cred.credential_id.clone(),
            key: cred.key.clone(),
            sign_count: 0,
        };
        let expect = AssertionExpect {
            rp: self.rp.clone(),
            challenge,
            user_verification: true,
        };
        fstp_webauthn::verify_assertion(&e.assertion, &stored, &expect)
            .ok()
            .map(|_| cred.staff)
    }

    /// Admits the destructive `job` at `now` (seconds) on two approvals,
    /// and spends both challenges.
    ///
    /// # Errors
    ///
    /// [`ControlError::Job`] for a job that is not destructive.
    /// [`ControlError::ApprovalRequired`] unless both approvals verify
    /// over this agent's digest of `job`, each from a pinned passkey with
    /// user verification, each fresh and unspent, from two distinct staff
    /// members. A refusal spends nothing.
    pub fn verify(
        &mut self,
        job: &PgagentJob,
        approvals: &[ApprovalEvidence; 2],
        now: i64,
    ) -> Result<VerifiedJob, ControlError> {
        let digest = job_digest(&DestructiveJob::pgagent(self.cluster, job.clone())?);
        let window = |e: &ApprovalEvidence| {
            e.issued_at <= now.saturating_add(AGENT_CLOCK_SKEW_SECS)
                && now.saturating_sub(e.issued_at) <= AGENT_APPROVAL_WINDOW_SECS
        };
        let [a, b] = approvals;
        let (Some(ca), Some(cb)) = (a.challenge_for(digest), b.challenge_for(digest)) else {
            return Err(ControlError::ApprovalRequired);
        };
        if !window(a) || !window(b) || ca == cb {
            return Err(ControlError::ApprovalRequired);
        }
        if [ca, cb]
            .iter()
            .any(|c| self.spent.contains_key(&(*c, digest)))
        {
            return Err(ControlError::ApprovalRequired);
        }
        let (Some(sa), Some(sb)) = (self.approver(digest, a), self.approver(digest, b)) else {
            return Err(ControlError::ApprovalRequired);
        };
        if sa == sb {
            return Err(ControlError::ApprovalRequired);
        }
        self.spent
            .retain(|_, at| now.saturating_sub(*at) <= AGENT_APPROVAL_WINDOW_SECS);
        if self.spent.len().saturating_add(2) > AGENT_MAX_SPENT {
            return Err(ControlError::ApprovalRequired);
        }
        self.spent.insert((ca, digest), a.issued_at);
        self.spent.insert((cb, digest), b.issued_at);
        Ok(VerifiedJob::new(job.clone()))
    }
}
