//! R-PR-13, I-98: the committee outcome on deliverables through the API
//! (`payment-requests.md` Deliverable acceptance).
//!
//! - A return or a rejection names its reason. A blank one is refused
//!   before anything is recorded.
//! - The grantee reads the milestone and the reason of an outcome in
//!   `payment.status`. The other readers of that view get no reason.
//! - While P-80 acceptances are missing, the view keeps the actual count,
//!   and only a reviewer who can still act has the work.
//!
//! Every account and text is synthetic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use super::*;
use crate::reference::authz::Policy;

const POST: ApiMethod = ApiMethod::Post;
const GET: ApiMethod = ApiMethod::Get;

/// The IN_EXECUTION world with its first request ACCEPTED: the line is
/// decided by REVIEWER and no deliverable outcome is recorded yet.
struct Case {
    seed: Seeder,
    x: ProposalId,
    programme: ProgrammeId,
    request: u128,
    milestone: u128,
}

impl Case {
    fn new() -> Case {
        let w = build(WorldKey {
            state: StateProfile::Proposal(StateTag::InExecution),
            policy: Policy::SUPERSAFE,
            variant: Variant::Main,
        })
        .unwrap_or_else(|e| panic!("world: {e}"));
        let x = w.targets.proposal.expect("X");
        let programme = w.targets.programme.expect("P");
        let request = w.targets.request.expect("a request under review");
        let line = w.targets.line.expect("its line");
        let mut seed = Seeder {
            ports: w.ports,
            core: w.core,
            now: w.now,
            command: 920_000,
            cookies: BTreeMap::new(),
            next_id: 92_000_000,
            admins: w.admins.iter().copied().collect(),
        };
        let r = fstp_domain::id::RequestId::from_raw(request);
        m5_checks(
            &mut seed,
            r,
            fstp_domain::id::LineId::from_raw(line),
            fstp_domain::payment::CheckPhase::Acceptance,
        )
        .unwrap();
        seed.api(
            REVIEWER,
            POST,
            &format!("/payment-requests/{request}/lines/{line}/decision"),
            &obj(vec![("approved", s("100.00")), ("currency", s("EUR"))]),
        )
        .unwrap();
        let milestone = seed
            .ports
            .engine
            .state()
            .core
            .payments()
            .summaries()
            .find(|q| q.request == r)
            .and_then(|q| q.lines.first().map(|l| l.milestone.raw()))
            .expect("the milestone");
        Case {
            seed,
            x,
            programme,
            request,
            milestone,
        }
    }

    /// Records `kind` on the milestone as `who`, with `reason` if given.
    fn decide(&mut self, who: AccountId, kind: &str, reason: Option<&str>) -> Result<(), String> {
        let mut outcome = vec![("type", s(kind))];
        if let Some(r) = reason {
            outcome.push(("reason", s(r)));
        }
        let path = format!(
            "/payment-requests/{}/milestones/{}/deliverables",
            self.request, self.milestone
        );
        self.seed
            .api(who, POST, &path, &obj(vec![("outcome", obj(outcome))]))
            .map(|_| ())
    }

    /// The request's row of `payment.status`, as `who` reads it.
    fn row(&mut self, who: AccountId) -> Value {
        let path = format!("/grants/{}/payment-requests", self.x.raw());
        let v = self.seed.api(who, GET, &path, &Value::Null).unwrap();
        let id = self.request.to_string();
        v.as_array()
            .expect("rows")
            .iter()
            .find(|r| str_member(r, "request").as_deref() == Some(id.as_str()))
            .cloned()
            .expect("the request's row")
    }

    /// The deliverables of the request's one milestone, as `who` reads them.
    fn deliverables(&mut self, who: AccountId) -> Value {
        let row = self.row(who);
        let all = row.get("deliverables").and_then(Value::as_array).unwrap();
        assert_eq!(all.len(), 1, "one milestone");
        let d = all.iter().next().cloned().unwrap();
        assert_eq!(
            str_member(&d, "milestone"),
            Some(self.milestone.to_string())
        );
        d
    }

    /// `(status, acceptances, needed)` as the grantee reads them.
    fn standing(&mut self) -> (String, u64, u64) {
        let d = self.deliverables(LEAD);
        let n = |k: &str| d.get(k).and_then(Value::as_u64).unwrap();
        (
            str_member(&d, "status").unwrap(),
            n("acceptances"),
            n("needed"),
        )
    }

    /// Whether the request is in `who`'s payment queue under `task`.
    fn queued(&mut self, who: AccountId, task: &str) -> bool {
        let v = self
            .seed
            .api(who, GET, "/me/payment-queue", &Value::Null)
            .unwrap();
        let id = self.request.to_string();
        v.as_array().expect("rows").iter().any(|r| {
            str_member(r, "task").as_deref() == Some(task)
                && r.get("request").and_then(|q| str_member(q, "request")) == Some(id.clone())
        })
    }

    /// Whether `who`'s mailbox asks for work of `kind` on the request.
    fn mailed(&mut self, who: AccountId, kind: &str) -> bool {
        let v = self
            .seed
            .api(who, GET, "/me/mailbox", &Value::Null)
            .unwrap();
        let id = self.request.to_string();
        v.get("messages")
            .and_then(Value::as_array)
            .expect("messages")
            .iter()
            .any(|m| {
                str_member(m, "kind").as_deref() == Some(kind)
                    && str_member(m, "request").as_deref() == Some(id.as_str())
            })
    }

    /// Whether the line review view of the request opens to `who`.
    fn reviews(&mut self, who: AccountId) -> bool {
        let path = format!(
            "/grants/{}/payment-requests/{}/line-review",
            self.x.raw(),
            self.request
        );
        self.seed.api(who, GET, &path, &Value::Null).is_ok()
    }

    /// Sets P-80 of the programme to `n` with one live `EditPolicy`.
    fn set_p80(&mut self, n: u32) {
        let head = {
            let state = self.seed.ports.engine.state();
            fstp_domain::policy::head(&state.core, self.programme)
                .expect("a head policy")
                .clone()
        };
        let mut v = fstp_domain_testkit::r#gen::policy::next_version(
            &head,
            fstp_domain::id::PolicyVersionId::from_raw(self.seed.id()),
        );
        let x = fstp_domain::policy::OpaqueValue::from_value(&Value::from(n)).expect("P-80");
        v.live.opaque.insert(fstp_domain::rules::ParamId::P80, x);
        self.seed
            .by(
                PM,
                Core::EditPolicy {
                    base: head.id,
                    version: Box::new(v),
                },
            )
            .unwrap_or_else(|e| panic!("P-80: {e}"));
    }
}

/// R-PR-13: a return or a rejection with a missing, empty or blank reason
/// is refused and records nothing. A substantive reason is taken.
#[test]
fn r_pr_13_blank_reason_is_refused_at_dispatch() {
    let mut c = Case::new();
    for kind in ["ChangesRequested", "Rejected"] {
        for blank in [None, Some(""), Some("   "), Some("\n\t \u{a0}")] {
            assert!(
                c.decide(REVIEWER, kind, blank).is_err(),
                "R-PR-13: {kind} with the reason {blank:?} was taken"
            );
        }
    }
    assert_eq!(c.standing(), ("open".to_owned(), 0, 1), "nothing recorded");
    c.decide(
        REVIEWER,
        "Rejected",
        Some("SYNTHETIC REASON: no public source"),
    )
    .unwrap_or_else(|e| panic!("R-PR-13: a substantive reason: {e}"));
    assert_eq!(c.standing().0, "rejected");
}

/// R-PR-13, R-AC-01: the grantee reads which milestone was returned or
/// rejected and why, in the payment status they already read. The team
/// member reads it too. Finance, the programme manager and the auditor
/// see the outcome without the reason.
#[test]
fn r_pr_13_grantee_reads_the_reason_and_the_milestone() {
    const REASON: &str = "SYNTHETIC REASON: the release tag is missing";
    for (kind, status) in [
        ("ChangesRequested", "changes_requested"),
        ("Rejected", "rejected"),
    ] {
        let mut c = Case::new();
        let open = c.deliverables(LEAD);
        assert_eq!(open.get("reason"), Some(&Value::Null), "no outcome yet");
        c.decide(REVIEWER, kind, Some(REASON)).unwrap();
        for who in [LEAD, TEAM] {
            let d = c.deliverables(who);
            assert_eq!(str_member(&d, "status").as_deref(), Some(status));
            assert_eq!(
                str_member(&d, "reason").as_deref(),
                Some(REASON),
                "R-PR-13: {who:?} reads the reason of {kind}"
            );
        }
        for who in [FINANCE, PM, AUDITOR] {
            let d = c.deliverables(who);
            assert_eq!(str_member(&d, "status").as_deref(), Some(status));
            assert_eq!(
                d.get("reason"),
                Some(&Value::Null),
                "R-AC-01: {who:?} reads no reason"
            );
        }
    }
}

/// R-PR-13, I-98, P-80: with two acceptances needed, the first one is one
/// of two and not an accepted milestone. The reviewer who gave it has no
/// more work, and the other one still has. The second acceptance completes
/// the count, and the work moves to the FSTP coordinator.
#[test]
fn r_pr_13_p80_partial_quorum_keeps_the_count_and_the_work() {
    let mut c = Case::new();
    c.set_p80(2);
    assert_eq!(c.standing(), ("open".to_owned(), 0, 2));
    for who in [REVIEWER, REVIEWER_2] {
        assert!(c.queued(who, "review"), "{who:?} has the work");
        assert!(c.mailed(who, "payment.review"), "{who:?} has the message");
        assert!(c.reviews(who), "{who:?} opens the review");
    }

    c.decide(REVIEWER, "Accepted", None).unwrap();
    assert_eq!(c.standing(), ("open".to_owned(), 1, 2), "one of two");
    assert!(!c.queued(REVIEWER, "review"), "the first has voted");
    assert!(!c.mailed(REVIEWER, "payment.review"));
    assert!(!c.reviews(REVIEWER));
    assert!(c.queued(REVIEWER_2, "review"), "the second can still act");
    assert!(c.mailed(REVIEWER_2, "payment.review"));
    assert!(c.reviews(REVIEWER_2));
    assert!(!c.queued(COORD, "accept"), "I-98: not accepted yet");

    c.decide(REVIEWER_2, "Accepted", None).unwrap();
    assert_eq!(c.standing(), ("accepted".to_owned(), 2, 2), "two of two");
    for who in [REVIEWER, REVIEWER_2] {
        assert!(!c.queued(who, "review"), "{who:?} has no more work");
        assert!(!c.mailed(who, "payment.review"));
        assert!(!c.reviews(who));
    }
    assert!(
        c.queued(COORD, "accept"),
        "R-PR-14: the coordinator is next"
    );
}

/// R-PR-13: while the lines are still under review, a row tells each
/// reviewer whether they accepted the milestone already, so the page
/// offers no second outcome. It names nobody else.
#[test]
fn r_pr_13_review_view_marks_the_callers_own_acceptance() {
    let mut c = Case::new();
    c.set_p80(2);
    let path = format!(
        "/grants/{}/payment-requests/{}/line-review",
        c.x.raw(),
        c.request
    );
    c.decide(REVIEWER, "Accepted", None).unwrap();
    let v = c.seed.api(REVIEWER_2, GET, &path, &Value::Null).unwrap();
    assert!(
        v.to_compact().contains(r#""accepted_by_me":false"#),
        "{}",
        v.to_compact()
    );
    let mine = c.deliverables(LEAD);
    assert_eq!(mine.get("accepted_by_me"), Some(&Value::Bool(false)));
}
