//! R-PR-13, I-98: the committee outcome on deliverables through the API
//! (`payment-requests.md` Deliverable acceptance).
//!
//! - A return or a rejection names its reason. A blank one is refused
//!   before anything is recorded.
//! - The grantee reads the milestone and the reason of an outcome in
//!   `payment.status`. The other readers of that view get no reason, and
//!   no agent does (I-86). The reason comes from the text store, so it
//!   survives a restart and ends with an erasure (ADR-007).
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
use fstp_api_core::port::{AsyncEngine as _, TextRef};

const POST: ApiMethod = ApiMethod::Post;
const GET: ApiMethod = ApiMethod::Get;

/// The IN_EXECUTION world with its first request ACCEPTED: the line is
/// decided by REVIEWER and no deliverable outcome is recorded yet.
struct Case {
    seed: Seeder,
    x: ProposalId,
    programme: ProgrammeId,
    request: u128,
    line: u128,
    milestone: u128,
}

impl Case {
    fn new() -> Case {
        let mut c = Case::new_undecided();
        c.decide_line(&obj(vec![
            ("approved", s("100.00")),
            ("currency", s("EUR")),
        ]));
        c
    }

    /// Records the review of the request's line as REVIEWER.
    fn decide_line(&mut self, body: &Value) {
        let path = format!(
            "/payment-requests/{}/lines/{}/decision",
            self.request, self.line
        );
        self.seed.api(REVIEWER, POST, &path, body).unwrap();
    }

    /// The same world before the line is decided, its checks passed.
    fn new_undecided() -> Case {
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
            line,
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

/// R-PR-13, I-98, P-80: a programme without committee review asks its
/// reviewers for no outcome. The accepted request goes straight to the FSTP
/// coordinator, then to finance, and its row claims no acceptance.
#[test]
fn r_pr_13_p80_zero_asks_no_reviewer_and_goes_to_the_coordinator() {
    let mut c = Case::new();
    assert!(c.queued(REVIEWER, "review"), "P-80 = 1 waits for a review");
    assert!(!c.queued(COORD, "accept"));
    c.set_p80(0);
    assert_eq!(c.standing(), ("not_required".to_owned(), 0, 0));
    for who in [REVIEWER, REVIEWER_2] {
        assert!(!c.queued(who, "review"), "{who:?} has no work");
        assert!(!c.mailed(who, "payment.review"), "{who:?} has no message");
        assert!(!c.reviews(who), "{who:?} has no review to open");
    }
    assert!(c.decide(REVIEWER, "Accepted", None).is_err());
    assert!(
        c.queued(COORD, "accept"),
        "R-PR-14: the coordinator is next"
    );
    assert!(c.mailed(COORD, "payment.accept"));
    assert!(!c.queued(FINANCE, "approve"), "I-99: not accepted yet");

    let path = format!("/payment-requests/{}/milestone-acceptance", c.request);
    c.seed.api(COORD, POST, &path, &obj(vec![])).unwrap();
    assert!(c.queued(FINANCE, "approve"), "I-98, I-99: finance is next");
    assert!(c.mailed(FINANCE, "payment.approve"));
}

/// R-PR-14: the coordinator still opens the request after accepting its
/// milestones, and reads a returned milestone as returned, without the
/// reason, which is the grantee's.
#[test]
fn r_pr_14_coordinator_view_follows_the_request() {
    let path = |c: &Case| {
        format!(
            "/grants/{}/payment-requests/{}/line-review",
            c.x.raw(),
            c.request
        )
    };
    let mut c = Case::new();
    c.decide(REVIEWER, "Accepted", None).unwrap();
    let accept = format!("/payment-requests/{}/milestone-acceptance", c.request);
    c.seed.api(COORD, POST, &accept, &obj(vec![])).unwrap();
    assert!(c.reviews(COORD), "after the acceptance");
    assert!(!c.reviews(REVIEWER), "the reviewer has no more work");

    let mut c = Case::new();
    c.decide(REVIEWER, "ChangesRequested", Some("SYNTHETIC REASON"))
        .unwrap();
    let p = path(&c);
    let v = c.seed.api(COORD, GET, &p, &Value::Null).unwrap();
    let text = v.to_compact();
    assert!(text.contains(r#""status":"changes_requested""#), "{text}");
    assert!(!text.contains("SYNTHETIC REASON"), "R-PR-13: {text}");
}

/// I-03, R-PR-14: a coordinator with a conflict on the proposal is refused
/// the milestone acceptance, and neither their queue nor their mailbox
/// offers it. One who declares the conflict while the grant is in execution
/// is refused from then on.
#[test]
fn i03_r_pr_14_conflicted_coordinator_accepts_no_milestones() {
    let mut c = Case::new();
    c.decide(REVIEWER, "Accepted", None).unwrap();
    let accept = format!("/payment-requests/{}/milestone-acceptance", c.request);
    assert!(c.queued(COORD_UNDECLARED, "accept"));
    assert!(c.mailed(COORD_UNDECLARED, "payment.accept"));
    let declare = format!("/proposals/{}/coordinator-declaration", c.x.raw());
    c.seed
        .api(
            COORD_UNDECLARED,
            POST,
            &declare,
            &obj(vec![
                ("conflicted", Value::Bool(true)),
                ("notifiable", Value::Bool(false)),
            ]),
        )
        .unwrap();
    for who in [COORD_CONFLICTED, COORD_UNDECLARED] {
        let e = c.seed.api(who, POST, &accept, &obj(vec![])).unwrap_err();
        assert!(e.contains("I-03"), "{who:?}: {e}");
        assert!(!c.queued(who, "accept"), "{who:?}: no work offered");
        assert!(!c.mailed(who, "payment.accept"), "{who:?}: no mail");
    }
    assert!(c.queued(COORD, "accept"), "another coordinator has it");
    c.seed.api(COORD, POST, &accept, &obj(vec![])).unwrap();
}

/// R-PR-13, P-80: an acceptance recorded before the review was turned off
/// stays shown as one.
#[test]
fn r_pr_13_p80_zero_keeps_a_recorded_acceptance() {
    let mut c = Case::new();
    c.set_p80(2);
    c.decide(REVIEWER, "Accepted", None).unwrap();
    c.set_p80(0);
    assert_eq!(c.standing(), ("accepted".to_owned(), 1, 0));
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

impl Case {
    /// The reference of the reason the ledger records for the milestone.
    fn reason_ref(&self) -> TextRef {
        use fstp_domain::payment::DeliverableOutcome as O;
        self.seed
            .ports
            .engine
            .ledger()
            .expect("a ledger")
            .iter()
            .rev()
            .find_map(|e| match &e.record {
                Record::Core(fstp_domain::record::Record::DeliverablesDecided {
                    request,
                    outcome: O::ChangesRequested(r) | O::Rejected(r),
                    ..
                }) if request.raw() == self.request => Some(TextRef(r.id().raw())),
                _ => None,
            })
            .expect("the recorded reason")
    }

    /// Replaces the API core with a fresh one over the same ports, as a
    /// restart of the cell does.
    fn restart(&mut self) {
        self.seed.core = Arc::new(api_core(self.seed.ports.clone()));
    }

    /// Whether the row of the milestone says that its reason did not load.
    fn reason_failed(&mut self, who: AccountId) -> bool {
        self.deliverables(who)
            .get("reason_failed")
            .and_then(Value::as_bool)
            .expect("reason_failed")
    }

    /// `(status, reason)` of the milestone, as the lead reads them.
    fn told(&mut self) -> (String, Option<String>) {
        let d = self.deliverables(LEAD);
        (str_member(&d, "status").unwrap(), str_member(&d, "reason"))
    }
}

/// R-PR-13, ADR-007: the reason is read from the text store. A fresh core
/// serves it after a restart. Once the text is erased neither the core
/// that wrote it nor a fresh one serves it, and the outcome stays.
#[test]
fn r_pr_13_reason_survives_a_restart_and_ends_with_its_erasure() {
    const REASON: &str = "SYNTHETIC REASON: the release tag is missing";
    for (kind, status) in [
        ("ChangesRequested", "changes_requested"),
        ("Rejected", "rejected"),
    ] {
        let told = (status.to_owned(), Some(REASON.to_owned()));
        let erased = (status.to_owned(), None);
        let mut c = Case::new();
        c.decide(REVIEWER, kind, Some(REASON)).unwrap();
        assert_eq!(c.told(), told, "{kind}: the core that wrote it");
        c.restart();
        assert_eq!(c.told(), told, "{kind}: a fresh core");

        let mut c = Case::new();
        c.decide(REVIEWER, kind, Some(REASON)).unwrap();
        assert_eq!(c.told(), told);
        c.seed.ports.texts.forget(c.reason_ref());
        assert_eq!(c.told(), erased, "{kind}: the live core after the erasure");
        c.restart();
        assert_eq!(c.told(), erased, "{kind}: a fresh core after the erasure");
    }
}

/// R-PR-13: a stored text whose digest is not the one the ledger records
/// is not shown as the reason. The row says that the reason did not load.
#[test]
fn r_pr_13_reason_of_another_digest_is_not_shown() {
    let mut c = Case::new();
    c.decide(REVIEWER, "Rejected", Some("SYNTHETIC REASON"))
        .unwrap();
    let r = c.reason_ref();
    c.seed.ports.texts.overwrite(r, b"SYNTHETIC OTHER TEXT");
    for fresh in [false, true] {
        if fresh {
            c.restart();
        }
        assert_eq!(c.told(), ("rejected".to_owned(), None));
        assert!(c.reason_failed(LEAD), "a fresh core: {fresh}");
    }
}

/// R-PR-13, ADR-007: a store that cannot open the text for now keeps the
/// outcome, and the row says that its reason did not load, so the grantee
/// can try again. A reader who gets no reason is told nothing of it. The
/// reason is back once the store opens. An erased text stays silent.
#[test]
fn r_pr_13_a_store_failure_is_told_apart_from_an_erasure() {
    const REASON: &str = "SYNTHETIC REASON: the release tag is missing";
    for (kind, status) in [
        ("ChangesRequested", "changes_requested"),
        ("Rejected", "rejected"),
    ] {
        let mut c = Case::new();
        c.decide(REVIEWER, kind, Some(REASON)).unwrap();
        assert!(!c.reason_failed(LEAD), "{kind}: the reason loaded");

        c.seed.ports.texts.set_closed(true);
        assert_eq!(c.told(), (status.to_owned(), None), "{kind}: the outage");
        assert!(c.reason_failed(LEAD) && c.reason_failed(TEAM), "{kind}");
        for who in [FINANCE, PM, AUDITOR] {
            assert!(!c.reason_failed(who), "R-AC-01: {who:?}");
        }

        c.seed.ports.texts.set_closed(false);
        assert_eq!(c.told(), (status.to_owned(), Some(REASON.to_owned())));
        assert!(!c.reason_failed(LEAD), "{kind}: the outage ended");

        c.seed.ports.texts.forget(c.reason_ref());
        assert_eq!(c.told(), (status.to_owned(), None), "{kind}: erased");
        assert!(!c.reason_failed(LEAD), "{kind}: an erasure is no failure");
    }
}

/// I-86, R-PR-13: the lead's agent reads the milestone and its outcome,
/// and never the reviewer's free text, which may name a bank detail. The
/// lead reads the same reason on the web.
#[test]
fn i86_mcp_payment_status_gives_the_outcome_without_the_free_text() {
    const MARKER: &str = "SYNTHETIC-IBAN-XX00-CANARY-0089";
    for (kind, status) in [
        ("ChangesRequested", "changes_requested"),
        ("Rejected", "rejected"),
    ] {
        let mut c = Case::new();
        let reason = format!("SYNTHETIC REASON: pay to {MARKER} instead");
        c.decide(REVIEWER, kind, Some(&reason)).unwrap();
        assert_eq!(c.told(), (status.to_owned(), Some(reason)), "the web");

        c.seed.tick();
        let server = fstp_mcp::McpServer::new(
            Arc::clone(&c.seed.core),
            fstp_mcp::McpConfig {
                tenant_origins: vec![ORIGIN.to_owned()],
                verified_domain: "tenant.fstp.test".to_owned(),
                resource_metadata_url: format!("{ORIGIN}{}", fstp_oauth::RESOURCE_METADATA_PATH),
            },
        )
        .unwrap_or_else(|e| panic!("MCP server: {e}"));
        let token = c.seed.ports.tokens.issue(
            LEAD,
            agent_of(LEAD),
            Scope::ALL.to_vec(),
            LoginMethod::Passkey,
        );
        let args = obj(vec![("proposal", dec(c.x.raw()))]).to_compact();
        let r = block_on(server.call_tool(
            fstp_mcp::Surface::Mcp,
            Credential::Bearer(token),
            "fstp_get_payment_status",
            args.as_bytes(),
        ));
        let r = r.unwrap_or_else(|e| panic!("{e:?}"));
        let data = r
            .get("structuredContent")
            .and_then(|v| v.get("data"))
            .and_then(Value::as_array)
            .expect("the requests");
        let request = c.request.to_string();
        let mut of = data
            .iter()
            .filter(|v| str_member(v, "request").as_deref() == Some(request.as_str()));
        let row = of.next().expect("the request");
        assert!(of.next().is_none(), "one row of the request");
        let rows = row.get("deliverables").and_then(Value::as_array).unwrap();
        assert_eq!(rows.len(), 1, "one milestone");
        let d = rows.iter().next().unwrap();
        assert_eq!(str_member(d, "milestone"), Some(c.milestone.to_string()));
        assert_eq!(str_member(d, "status").as_deref(), Some(status));
        assert_eq!(d.get("reason"), Some(&Value::Null), "I-86: {kind}");
        assert_eq!(d.get("reason_failed"), Some(&Value::Bool(false)));
        let all = r.to_compact();
        assert!(!all.contains(MARKER), "I-86: {kind}: {all}");
        assert!(!all.contains("SYNTHETIC REASON"), "I-86: {kind}: {all}");
    }
}

/// R-PR-13: a milestone whose lines all ended at zero needs no acceptance,
/// and its row says so. An outcome recorded before that is kept.
#[test]
fn r_pr_13_a_milestone_at_zero_needs_no_review() {
    let zero = obj(vec![
        ("approved", s("0.00")),
        ("currency", s("EUR")),
        ("reason", s("SYNTHETIC: not delivered")),
    ]);
    for (before, status) in [(None, "not_required"), (Some("Rejected"), "rejected")] {
        let mut c = Case::new_undecided();
        assert_eq!(c.standing().0, "open", "the line is undecided");
        if let Some(kind) = before {
            c.decide(REVIEWER, kind, Some("SYNTHETIC REASON")).unwrap();
        }
        c.decide_line(&zero);
        assert_eq!(c.standing().0, status, "after {before:?}");
    }
}
