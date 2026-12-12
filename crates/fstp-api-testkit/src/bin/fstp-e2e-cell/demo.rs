//! The demo page of one cell, on its loopback control base only (layering
//! rule A9). It is a plain HTML page with no script, for a person running
//! the demo by hand:
//!
//! - `GET /demo`: the scene, every unused one-time sign-in link with the
//!   person it is for and one line on what that person can do in the
//!   scene, and every message the cell has sent, so a sign-up proof can
//!   be opened without an email server.
//! - `GET /demo/review?stage=<stage>` and `GET /demo/applicant?at=<at>`: a
//!   fresh cell seeded as `POST /test/scenario/*` seeds it.
//! - `GET /demo/setup`: a fresh cell where programme manager M1 holds a
//!   fully built programme draft (`crate::scenario::setup`).
//! - `GET /demo/reset`: the cell at first start, with its first tenant
//!   admin's link.
//! - `GET /demo/advance?minutes=<n>`: moves the cell clock forward.
//! - `GET /demo/inbox`: with `--demo-signin` only, every email the cell
//!   captured instead of sending, with its link and code (ADR-008 record
//!   of lane L37).
//! - `GET /demo/tokens.css` and `GET /demo/front-door.css`: the token
//!   sheet of lane m4/site (`web/src/auth/tokens.css`, a copy of
//!   `design/tokens.css`) and the page rules, so the page sits on the
//!   same tokens as the cell's pages (I-70).
//!
//! The page is the front door of the demo (lane m4/site scope item 7): it
//! names the scene the cell holds (`#demo-scene`), then each synthetic
//! person with their role (`[data-demo-role]`), one line on what they can
//! do (`[data-demo-does]`) and their one-time enrolment link, which stays
//! the first link of the person (`e2e/navigation/support.ts` `DemoPage`).
//! On a cell started with `--demo-signin`, each person also gets a "Sign
//! in as <name>" link (`crate::demo_signin`). In a scene with a published
//! call, the top bar links the public open calls page on the cell origin
//! (`a[data-demo-link="public-calls"]`, R-PB-04).
//!
//! The scene and clock links change the cell on a GET, so a person can
//! follow them from this page. A request from this page carries
//! `Sec-Fetch-Site: same-origin`, which only the control base itself can
//! send. A cell origin is another site, so no cell page reaches these
//! routes: `Sec-Fetch-Site: cross-site` and any `Origin` are refused, as
//! on the other control routes.

use fstp_http::{Method, Request, Response, StatusCode};

use std::collections::BTreeSet;

use fstp_domain::StateTag;
use fstp_domain::assignment::{AssignmentKind, AssignmentStatus};
use fstp_domain::id::{AccountId, ProgrammeId, ProposalId};
use fstp_domain::roles::{BindingScope, Role};

use crate::{Inner, Site, control, demo_signin, lock, scenario, wire};

/// The page rules of the front door, on the token sheet.
const FRONT_DOOR_CSS: &str = include_str!("front-door.css");

/// The review stages of [`scenario::ReviewAt`], in the order a call runs.
const REVIEW_STAGES: [&str; 7] = [
    "submitted",
    "stage1",
    "stage1_scored",
    "stage2",
    "ranked",
    "ranked_tie",
    "irc_review",
];

/// The applicant states of [`scenario::At`].
const APPLICANT_AT: [&str; 8] = [
    "OPEN_CALL",
    // M7 lane L-DEMO: a corpus draft for the pre-check.
    "DRAFT",
    "STAGE2",
    "IRC_REVIEW_MINOR",
    "NEGOTIATION",
    "NOT_SELECTED",
    "DEFERRED_AFTER_CONCERN",
    "INELIGIBLE",
];

/// Whether `req` may use the demo routes: a loopback `Host` of the control
/// base, no `Origin`, and a `Sec-Fetch-Site` of `none` (typed or
/// bookmarked) or `same-origin` (a link on this page), or none at all.
fn allowed(site: &Site, req: &Request) -> bool {
    if req.method != Method::GET || req.headers.get("origin").is_some() {
        return false;
    }
    if let Some(v) = req.headers.get("sec-fetch-site")
        && !matches!(v.as_bytes(), b"none" | b"same-origin")
    {
        return false;
    }
    control::loopback_host(&site.info, req)
}

/// Answers one demo request.
pub(crate) async fn handle(site: &Site, req: Request) -> Response {
    // A link from the demo application crosses origins. This static entry
    // contains no cell state. Reading messages requires a separate click
    // on the control origin and goes through the usual front-door checks.
    if req.target.path() == "/demo/open-mail"
        && site.info.demo_signin
        && req.method == Method::GET
        && control::loopback_host(&site.info, &req)
    {
        return html(include_str!("open-mail.html").as_bytes().to_vec());
    }
    if !allowed(site, &req) {
        return wire::refuse(StatusCode::FORBIDDEN, "control");
    }
    if let Some(r) = crate::grantdemo::forge(&req) {
        return r;
    }
    if let Some(r) = crate::maildemo::route(&req) {
        return r;
    }
    if let Some(r) = scenario::fastflow::route(site, &req).await {
        return r;
    }
    let path = req.target.path().to_owned();
    let done = match path.as_str() {
        "/demo" | "/demo/" => return page(site),
        // ADR-008 record of lane L37: the demo inbox, with the demo flag
        // only.
        "/demo/inbox" if site.info.demo_signin => return inbox(site),
        "/demo/tokens.css" => {
            return match site.info.auth_assets.file("auth/tokens.css") {
                Some((kind, bytes)) => style(kind, bytes.to_vec()),
                None => wire::not_found(),
            };
        }
        "/demo/front-door.css" => {
            return style(
                "text/css; charset=utf-8",
                FRONT_DOOR_CSS.as_bytes().to_vec(),
            );
        }
        "/demo/reset" => control::fresh(&site.info).map(|f| site.replace(f.inner)),
        "/demo/review" => match wire::query_param(&req, "stage") {
            Some(s) if REVIEW_STAGES.contains(&s.as_str()) => scenario::demo_review(site, &s).await,
            _ => return wire::bad("stage"),
        },
        "/demo/applicant" => match wire::query_param(&req, "at") {
            Some(a) if APPLICANT_AT.contains(&a.as_str()) => {
                scenario::demo_applicant(site, &a).await
            }
            _ => return wire::bad("at"),
        },
        "/demo/setup" => scenario::setup::demo(site).await,
        "/demo/grant" => match wire::query_param(&req, "at") {
            Some(a) if scenario::postgrant::SCENES.contains(&a.as_str()) => {
                scenario::postgrant::demo(site, &a).await
            }
            _ => return wire::bad("at"),
        },
        "/demo/clock" => match wire::query_param(&req, "to") {
            Some(t) => crate::grantdemo::clock_to(&site.inner(), &t),
            None => return wire::bad("to"),
        },
        "/demo/forge/fail" => {
            crate::pump::arm_forge_failure();
            Ok(())
        }
        "/demo/advance" => {
            match wire::query_param(&req, "minutes").and_then(|m| m.parse::<i64>().ok()) {
                Some(m) if (1..=10_080).contains(&m) => {
                    site.inner()
                        .ports
                        .clock
                        .advance(m.saturating_mul(60_000_000));
                    Ok(())
                }
                _ => return wire::bad("minutes"),
            }
        }
        _ => return wire::not_found(),
    };
    match done {
        Ok(()) => {
            let mut r = Response::new(StatusCode::SEE_OTHER);
            let _ = r.headers.try_insert("location", "/demo");
            r
        }
        Err(e) => wire::refuse(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

/// A stylesheet of the front door.
fn style(kind: &str, bytes: Vec<u8>) -> Response {
    let mut r = Response::with_body(StatusCode::OK, kind, bytes);
    let _ = r.headers.try_insert("cache-control", "no-store");
    let _ = r.headers.try_insert("x-content-type-options", "nosniff");
    r
}

/// `s` escaped for HTML text and double-quoted attribute values.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `n` and the noun `one` or `many` after it, such as `2 review
/// assignments`.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The unreleased assignments of one kind that a person holds: those
/// whose page still opens, those of them awaiting the declaration, and
/// the finished ones.
#[derive(Default)]
struct Tally {
    open: usize,
    waiting: usize,
    finished: usize,
}

impl Tally {
    /// The words for the tally, such as `2 review assignments to work
    /// on, 2 to declare first`. `then` follows the count waiting.
    fn say(&self, one: &str, many: &str, then: &str) -> String {
        if self.open == 0 {
            return if self.finished == 0 {
                format!("no {one} in this scene")
            } else {
                format!("no {one} open in this scene ({} finished)", self.finished)
            };
        }
        let mut s = format!(
            "{} to work on, {} {then}",
            count(self.open, one, many),
            self.waiting
        );
        if self.finished > 0 {
            s.push_str(&format!(", and {} finished", self.finished));
        }
        s
    }
}

/// One short line on what the person with `account` can do in the
/// scene the cell holds now, read from its state: the tenant admin set,
/// the person's bindings and their assignments.
///
/// Interim, pending Daniel (design section 15.0, 2026-10-31): Daniel
/// reported that the demo gives a person nothing to do after the
/// passkey. Each line says where the home page leads that person.
pub(crate) fn what_they_can_do(inner: &Inner, account: AccountId) -> String {
    let state = inner.ports.engine.state();
    let core = &state.core;
    let now = inner.ports.clock.read();
    let mut parts: Vec<String> = Vec::new();
    if inner.ports.tenant.holds_admin(account) {
        parts.push(
            "Tenant admin: the onboarding steps, a new programme draft and the approval inbox."
                .to_owned(),
        );
    }
    if account == scenario::postgrant::REPORT_APPROVER {
        parts.push(
            "Financial signatory: approve each funder report that the programme manager generated."
                .to_owned(),
        );
    }
    let roster = core.roster();
    let mut staff: BTreeSet<Role> = BTreeSet::new();
    let mut managed: BTreeSet<ProgrammeId> = BTreeSet::new();
    let mut receiving: BTreeSet<(ProposalId, Role)> = BTreeSet::new();
    let mine = roster
        .bindings()
        .map(|(_, b)| (*b, b.active_at(now)))
        .chain(roster.ended().map(|(_, e)| (e.binding, false)));
    for (b, active) in mine.filter(|(b, _)| b.account == account) {
        match b.scope {
            BindingScope::Programme if active => {
                staff.insert(b.role);
                if b.role == Role::ProgrammeManager {
                    managed.insert(b.programme);
                }
            }
            BindingScope::Proposal { proposal, .. } => {
                receiving.insert((proposal, b.role));
            }
            BindingScope::Programme => {}
        }
    }
    // Each assignment the person holds, unreleased, by whether its page
    // still opens: a reviewer's while its proposal is in a review stage
    // (or, before the declaration, in the states the declaration view
    // opens in), an IRC member's while its proposal is in IRC_REVIEW.
    // A finished assignment is counted apart, so the line never promises
    // work whose page refuses (review findings U2 and U3).
    let tally = |irc: bool| {
        let mut t = Tally::default();
        for (_, a) in core.review().assignments() {
            if a.reviewer != account
                || !a.unreleased()
                || matches!(a.kind, AssignmentKind::Irc) != irc
            {
                continue;
            }
            let tag = fstp_domain::view::proposal_state(core, a.proposal);
            let waiting = matches!(a.status, AssignmentStatus::AwaitingDeclaration);
            let open = match tag {
                Some(StateTag::IrcReview) => irc,
                Some(StateTag::Stage1 | StateTag::Stage2) => !irc,
                Some(StateTag::Submitted | StateTag::Negotiation) => !irc && waiting,
                _ => false,
            };
            if !open {
                t.finished = t.finished.saturating_add(1);
            } else if waiting {
                t.open = t.open.saturating_add(1);
                t.waiting = t.waiting.saturating_add(1);
            } else {
                t.open = t.open.saturating_add(1);
            }
        }
        t
    };
    for role in staff {
        parts.push(match role {
            Role::ProgrammeManager => {
                if managed.iter().any(|p| state.creator.draft(*p).is_some()) {
                    "Programme manager: the programme editor and people pages of the programme, and its call boards."
                        .to_owned()
                } else {
                    // A programme without a creator draft would refuse
                    // both pages that read one (review finding U1).
                    "Programme manager: the board of each published call of the programme.".to_owned()
                }
            }
            Role::CallDrafter => "Call drafter: the knock-out criteria of the programme on its Home page, and its call boards.".to_owned(),
            Role::FstpCoordinator => {
                "FSTP coordinator: the intake queue and the board of each published call.".to_owned()
            }
            Role::CommitteeMember => format!(
                "Committee member: {}, and the ranking of each published call.",
                tally(false).say("review assignment", "review assignments", "to declare first")
            ),
            // No read of this crate gives the open cut-off rounds, which
            // only the API core's journal folds, so the line promises
            // none. The home page links one when it is open (review
            // finding U4).
            Role::CommitteeChair => {
                "Committee chair: the ranking of each published call.".to_owned()
            }
            Role::IrcMember => format!(
                "IRC member: {}.",
                tally(true).say("IRC case", "IRC cases", "to declare first, then validate or raise a concern")
            ),
            Role::FinanceApprover => "Finance approver: approve payment requests, verify bank details and hardship evidence on the operations home page.".to_owned(),
            Role::PaymentReleaser => "Payment releaser: release approved payments after the bank hold, and open the payee page.".to_owned(),
            Role::ContractSignatory => "Contract signatory: countersign each contract the lead signed.".to_owned(),
            Role::Auditor => "Auditor: read the audit log, the contracts and the funder reports.".to_owned(),
            other => format!(
                "{}: this release has no page for this role yet.",
                fstp_access::role_wire_name(other)
            ),
        });
    }
    for (proposal, role) in receiving {
        let tag =
            fstp_domain::view::proposal_state(core, proposal).map_or("UNKNOWN", |t| t.spec_name());
        let p = proposal.raw();
        parts.push(match role {
            Role::Applicant => {
                format!("Lead applicant of proposal {p}, now {tag}: open it from the home page.")
            }
            Role::Guardian => {
                format!("Guardian of proposal {p}, now {tag}: give consent on its guardian page.")
            }
            _ => format!("Team member of proposal {p}, now {tag}."),
        });
    }
    if parts.is_empty() {
        parts.push("No role in this scene: the home page offers the open calls.".to_owned());
    }
    parts.join(" ")
}

/// The roles of `account` in the scene, in words, such as `FSTP
/// coordinator` or `Applicant (lead)`, for the front door.
pub(crate) fn roles_of(inner: &Inner, account: AccountId) -> String {
    let state = inner.ports.engine.state();
    let now = inner.ports.clock.read();
    let mut words: Vec<&str> = Vec::new();
    if inner.ports.tenant.holds_admin(account) {
        words.push("Tenant admin");
    }
    if account == scenario::postgrant::REPORT_APPROVER {
        words.push("Financial signatory");
    }
    let roster = state.core.roster();
    let mut roles: BTreeSet<Role> = BTreeSet::new();
    let mut receiving: BTreeSet<Role> = BTreeSet::new();
    for (_, b) in roster.bindings() {
        if b.account != account {
            continue;
        }
        match b.scope {
            BindingScope::Programme if b.active_at(now) => {
                roles.insert(b.role);
            }
            BindingScope::Proposal { .. } => {
                receiving.insert(b.role);
            }
            BindingScope::Programme => {}
        }
    }
    for role in roles {
        words.push(match role {
            Role::ProgrammeManager => "Programme manager",
            Role::CallDrafter => "Call drafter",
            Role::FstpCoordinator => "FSTP coordinator",
            Role::CommitteeMember => "Committee member",
            Role::CommitteeChair => "Committee chair",
            Role::IrcMember => "IRC member",
            Role::FinanceApprover => "Finance approver",
            Role::PaymentReleaser => "Payment releaser",
            Role::ContractSignatory => "Contract signatory",
            Role::Auditor => "Auditor",
            _ => "Staff role without a page yet",
        });
    }
    for role in receiving {
        words.push(match role {
            Role::Applicant => "Applicant (lead)",
            Role::Guardian => "Guardian",
            _ => "Applicant team member",
        });
    }
    if words.is_empty() {
        return "No role".to_owned();
    }
    words.join(", ")
}

/// Where `account` sits on the front door: the tenant admin, the FSTP
/// coordinator, the programme manager, the call drafter, the committee
/// chair, the committee members, the IRC members, other staff, then the
/// applicants and their teams, then anyone with no role. A person who
/// holds several roles sits with the first of them.
fn role_rank(inner: &Inner, account: AccountId) -> u8 {
    let state = inner.ports.engine.state();
    let now = inner.ports.clock.read();
    let mut rank: u8 = 10;
    if inner.ports.tenant.holds_admin(account) {
        rank = 0;
    }
    for (_, b) in state.core.roster().bindings() {
        if b.account != account {
            continue;
        }
        let r = match b.scope {
            BindingScope::Programme if b.active_at(now) => match b.role {
                Role::FstpCoordinator => 1,
                Role::ProgrammeManager => 2,
                Role::CallDrafter => 3,
                Role::CommitteeChair => 4,
                Role::CommitteeMember => 5,
                Role::IrcMember => 6,
                _ => 7,
            },
            BindingScope::Proposal { .. } => match b.role {
                Role::Applicant => 8,
                _ => 9,
            },
            BindingScope::Programme => 10,
        };
        rank = rank.min(r);
    }
    rank
}

/// The line on what `account` can do, kept under 40 words: the whole
/// line of [`what_they_can_do`], or its first sentences that fit.
pub(crate) fn short_line(inner: &Inner, account: AccountId) -> String {
    let line = what_they_can_do(inner, account);
    if line.split_whitespace().count() < 40 {
        return line;
    }
    let mut out = String::new();
    for sentence in line.split_inclusive(". ") {
        let next = format!("{out}{sentence}");
        if next.split_whitespace().count() >= 40 {
            break;
        }
        out = next;
    }
    if out.is_empty() {
        line.split_whitespace()
            .take(39)
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        out.trim_end().to_owned()
    }
}

/// One person the switcher of a demo session lists
/// (`crate::demo_signin`): the same words the demo page shows for them.
#[derive(Debug)]
pub(crate) struct ScenePerson {
    pub(crate) account: AccountId,
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) roles: String,
    pub(crate) does: String,
}

/// The people of the scene for the switcher of a demo session: each
/// person the demo page lists (an unused one-time enrolment link), and
/// `current`, each once, in the order of the demo page.
pub(crate) fn scene_people(inner: &Inner, current: AccountId) -> Vec<ScenePerson> {
    let named: Vec<(AccountId, String)> = {
        let auth = lock(&inner.auth);
        let mut accounts: BTreeSet<AccountId> =
            auth.open_invites().into_iter().map(|(a, _)| a).collect();
        accounts.insert(current);
        accounts
            .into_iter()
            .map(|a| (a, auth.email_of(a).unwrap_or("").to_owned()))
            .collect()
    };
    let mut sorted: Vec<(u8, String, AccountId, String)> = named
        .into_iter()
        .map(|(account, email)| {
            let name =
                scenario::persona_label(account).map_or_else(|| email.clone(), str::to_owned);
            (role_rank(inner, account), name, account, email)
        })
        .collect();
    sorted.sort();
    sorted
        .into_iter()
        .map(|(_, name, account, email)| ScenePerson {
            account,
            name,
            email,
            roles: roles_of(inner, account),
            does: short_line(inner, account),
        })
        .collect()
}

/// The public open calls page of the scene (R-PB-01, R-PB-04, design
/// section 3.10): `/p/{programme}/` of the first programme with a
/// published call, by its id in decimal, which the public routes accept
/// as its slug. `None` in a scene with no published call.
fn public_calls_path(inner: &Inner) -> Option<String> {
    let state = inner.ports.engine.state();
    state
        .core
        .calls()
        .iter()
        .filter(|(_, c)| c.status() == fstp_domain::programme::CallStatus::Published)
        .map(|(_, c)| c.programme())
        .min()
        .map(|p| format!("/p/{}/", p.raw()))
}

/// Microseconds of the cell clock in one second.
const MICROS_PER_SECOND: i64 = 1_000_000;

/// Seconds in one day.
const SECONDS_PER_DAY: i64 = 86_400;

/// The month names of [`date_time`].
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The civil date of `days` since 1970-01-01: year, month (1 to 12) and
/// day, on integers only.
fn civil(days: i64) -> (i64, i64, i64) {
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
    (y, m, d)
}

/// The day number and the time of day of `at`, a cell clock reading in
/// microseconds.
fn day_and_time(at: i64) -> (i64, String) {
    let secs = at.div_euclid(MICROS_PER_SECOND);
    let rem = secs.rem_euclid(SECONDS_PER_DAY);
    (
        secs.div_euclid(SECONDS_PER_DAY),
        format!(
            "{:02}:{:02}",
            rem.div_euclid(3_600),
            rem.rem_euclid(3_600).div_euclid(60)
        ),
    )
}

/// The date of day number `day`, such as `30 October 2026`.
fn date_of(day: i64) -> String {
    let (y, m, d) = civil(day);
    let month = usize::try_from(m.saturating_sub(1))
        .ok()
        .and_then(|i| MONTHS.get(i))
        .copied()
        .unwrap_or("");
    format!("{d} {month} {y}")
}

/// `at`, a cell clock reading in microseconds, in words, such as
/// `30 October 2026, 05:00 UTC`.
pub(crate) fn date_time(at: i64) -> String {
    let (day, time) = day_and_time(at);
    format!("{}, {time} UTC", date_of(day))
}

/// `at` in words relative to `now`, both cell clock readings in
/// microseconds: `today at 05:00`, `tomorrow at 05:00`, `in 14 days, on
/// 13 November 2026` or `3 days ago, on 27 October 2026`.
pub(crate) fn relative(at: i64, now: i64) -> String {
    let (day, time) = day_and_time(at);
    let (today, _) = day_and_time(now);
    match day.saturating_sub(today) {
        0 => format!("today at {time}"),
        1 => format!("tomorrow at {time}"),
        -1 => format!("yesterday at {time}"),
        n if n > 1 => format!("in {n} days, on {}", date_of(day)),
        n => format!("{} days ago, on {}", n.saturating_neg(), date_of(day)),
    }
}

/// One scene link of the front door: its `href`, its name and one line
/// on what the cell holds after it.
struct SceneLink {
    href: String,
    name: &'static str,
    line: &'static str,
}

/// The name and line of the review stage `s`.
fn review_words(s: &str) -> (&'static str, &'static str) {
    match s {
        "submitted" => ("Submitted", "Proposals are in and wait for intake."),
        "stage1" => ("Stage 1 review", "Committee members review in stage 1."),
        "stage1_scored" => ("Stage 1 scored", "Every stage 1 review is scored."),
        "stage2" => ("Stage 2 review", "Proposals are in stage 2 review."),
        "ranked" => ("Ranked", "The proposals are ranked."),
        "ranked_tie" => ("Ranked with a tie", "Two proposals share a rank."),
        "irc_review" => ("IRC review", "IRC members review the cases."),
        _ => ("", ""),
    }
}

/// The name and line of the applicant state `a`.
fn applicant_words(a: &str) -> (&'static str, &'static str) {
    match a {
        "OPEN_CALL" => ("Open call", "A call is open for proposals."),
        "DRAFT" => ("Draft proposal", "A lead has a draft for the pre-check."),
        "STAGE2" => ("Stage 2", "A lead answers the stage 2 questions."),
        "IRC_REVIEW_MINOR" => ("IRC review", "A proposal is in IRC review."),
        "NEGOTIATION" => ("Negotiation", "A selected proposal is in negotiation."),
        "NOT_SELECTED" => ("Not selected", "A proposal was not selected."),
        "DEFERRED_AFTER_CONCERN" => (
            "Deferred after a concern",
            "A decision waits after a concern.",
        ),
        "INELIGIBLE" => ("Ineligible", "A proposal was found ineligible."),
        _ => ("", ""),
    }
}

/// The name and line of the grant scene `g`.
fn grant_words(g: &str) -> (&'static str, &'static str) {
    match g {
        "NEGOTIATION_READY" => ("Ready to negotiate", "The grant is ready for negotiation."),
        "SENT" => (
            "Agreement sent",
            "The grant agreement is out for signature.",
        ),
        "EFFECTIVE" => ("In force", "The grant agreement is in force."),
        "IN_EXECUTION" => ("Project running", "The project works on its milestones."),
        "UNDER_REVIEW" => ("Report in review", "A milestone report waits for review."),
        "PAID" => ("Paid", "A milestone payment went out."),
        "ALL_CLOSED" => ("Closed", "Every milestone is closed."),
        "HARDSHIP" => ("Hardship", "A running project asks for hardship help."),
        _ => ("", ""),
    }
}

/// The scene `raw` the cell holds, in words with its code beside it,
/// which the browser tests read.
fn scene_html(raw: &str) -> String {
    let name = scene_groups()
        .into_iter()
        .flat_map(|(_, links)| links)
        .find(|l| l.href.ends_with(&format!("={raw}")))
        .map(|l| l.name)
        .or(match raw {
            "programme_setup" => Some("Programme setup"),
            "fast_flow" => Some("Fast flow"),
            _ => None,
        });
    match name {
        Some(n) if n != raw => format!("{} <code class=\"scene-code\">{}</code>", esc(n), esc(raw)),
        _ => esc(raw),
    }
}

/// The scene groups of the front door, in the order a programme runs.
fn scene_groups() -> Vec<(&'static str, Vec<SceneLink>)> {
    let setup = vec![SceneLink {
        href: "/demo/setup".to_owned(),
        name: "Programme setup",
        line: "Programme manager M1 holds a fully built draft.",
    }];
    let applicant = APPLICANT_AT
        .iter()
        .map(|a| {
            let (name, line) = applicant_words(a);
            SceneLink {
                href: format!("/demo/applicant?at={a}"),
                name,
                line,
            }
        })
        .collect();
    let review = REVIEW_STAGES
        .iter()
        .map(|s| {
            let (name, line) = review_words(s);
            SceneLink {
                href: format!("/demo/review?stage={s}"),
                name,
                line,
            }
        })
        .collect();
    let grant = scenario::postgrant::SCENES
        .iter()
        .map(|g| {
            let (name, line) = grant_words(g);
            SceneLink {
                href: format!("/demo/grant?at={g}"),
                name,
                line,
            }
        })
        .collect();
    vec![
        ("Programme", setup),
        ("Applicants", applicant),
        ("Review", review),
        (
            "Fast flow",
            scenario::fastflow::LINKS
                .iter()
                .map(|(href, name, line)| SceneLink {
                    href: (*href).to_owned(),
                    name,
                    line,
                })
                .collect(),
        ),
        ("Grants", grant),
    ]
}

/// The scene section of the front door.
fn scenes_html() -> String {
    let mut groups = String::new();
    for (title, links) in scene_groups() {
        let items: String = links
            .iter()
            .map(|l| {
                format!(
                    "<li><a href=\"{h}\">{n}</a><span class=\"scene-line\">{d}</span></li>\n",
                    h = esc(&l.href),
                    n = esc(l.name),
                    d = esc(l.line),
                )
            })
            .collect();
        groups.push_str(&format!(
            "<div class=\"scene-group\"><h3>{t}</h3>\n<ul class=\"scene-list\">\n{items}</ul></div>\n",
            t = esc(title),
        ));
    }
    format!(
        "<section class=\"card demo-section\" aria-labelledby=\"demo-scenes\"><h2 id=\"demo-scenes\">Choose a scene</h2>\n\
<p class=\"muted\">A scene replaces the whole cell and makes new sign-in links.</p>\n\
<div class=\"scene-groups\">\n{groups}</div></section>\n"
    )
}

/// The test controls of the front door: reset, the clock, the fake
/// forge and the faults of the test mail server.
fn controls_html() -> String {
    let link = |href: &str, text: &str| {
        format!(
            "<a class=\"btn btn--secondary btn--small\" href=\"{}\">{}</a>",
            esc(href),
            esc(text)
        )
    };
    let group = |title: &str, links: Vec<String>| {
        format!(
            "<div class=\"control-group\"><h3>{}</h3><p class=\"control-row\">{}</p></div>\n",
            esc(title),
            links.join(" ")
        )
    };
    let grant_clock: Vec<String> = crate::grantdemo::CLOCK_LINKS
        .iter()
        .map(|(k, t)| link(&format!("/demo/clock?to={k}"), t))
        .collect();
    let groups = [
        group("Cell", vec![link("/demo/reset", "Reset to an empty cell")]),
        group(
            "Clock",
            vec![
                link("/demo/advance?minutes=60", "Forward 1 hour"),
                link("/demo/advance?minutes=1440", "Forward 1 day"),
            ],
        ),
        group("Grant clock", grant_clock),
        group(
            "Code forge",
            vec![
                link(
                    "/demo/forge/synthetic-sensor-kit",
                    "Open the public repository",
                ),
                link("/demo/forge/fail", "Fail the next checks once"),
            ],
        ),
        group(
            "Test mail server, once each",
            vec![
                link("/demo/mail/fault?kind=refuse451", "Refuse the next message"),
                link(
                    "/demo/mail/fault?kind=drop",
                    "Drop the connection after sending",
                ),
                link(
                    "/demo/mail/fault?kind=lose_reply",
                    "Accept, then lose the reply",
                ),
            ],
        ),
    ];
    format!(
        "<section class=\"card demo-section\" aria-labelledby=\"demo-controls\"><h2 id=\"demo-controls\">Test controls</h2>\n\
<p class=\"muted\">Each control changes this cell and comes back to this page.</p>\n{}</section>\n",
        groups.concat()
    )
}

/// The demo page.
fn page(site: &Site) -> Response {
    let inner = site.inner();
    let invites = lock(&inner.auth).open_invites();
    // Grouped by role, then by name, so the page reads the same way in
    // every scene (lane m4/site scope item 7).
    let mut sorted: Vec<(u8, String, AccountId, String, String)> = invites
        .into_iter()
        .map(|(account, url)| {
            let email = lock(&inner.auth).email_of(account).unwrap_or("").to_owned();
            let who = scenario::persona_label(account)
                .unwrap_or(&email)
                .to_owned();
            (role_rank(&inner, account), who, account, url, email)
        })
        .collect();
    sorted.sort();
    let mut people = String::new();
    for (_, who, account, url, email) in sorted {
        // The visible words stay short. The accessible name is still
        // "Sign in as <name>", which the browser tests look for.
        let signin = if site.info.demo_signin {
            match demo_signin::link(&site.info, &inner, account) {
                Ok(link) => format!(
                    "<a class=\"btn btn--primary btn--small\" data-demo-signin href=\"{l}\" target=\"_blank\" rel=\"noopener\">Sign in<span class=\"visually-hidden\"> as {w}</span></a>",
                    l = esc(&link),
                    w = esc(&who),
                ),
                Err(_) => String::new(),
            }
        } else {
            String::new()
        };
        // The name link stays the first link of the person, and the email
        // the only `small` (`e2e/navigation/support.ts` `DemoPage`). A person
        // with no persona name shows the email once, under an enrol link.
        let name = if who == email {
            "Enrol a passkey"
        } else {
            who.as_str()
        };
        people.push_str(&format!(
            "<li class=\"person\"><div class=\"person-main\"><p class=\"person-name\"><a href=\"{u}\" target=\"_blank\" rel=\"noopener\">{w}</a><small>{e}</small></p>\n\
<p class=\"person-does\"><span data-demo-does>{n}</span></p></div>\n\
<div class=\"person-side\"><strong class=\"badge badge--neutral\" data-glyph data-demo-role>{r}</strong>{signin}</div></li>\n",
            u = esc(&url),
            w = esc(name),
            e = esc(&email),
            r = esc(&roles_of(&inner, account)),
            n = esc(&short_line(&inner, account)),
        ));
    }
    let auth = lock(&inner.auth);
    if people.is_empty() {
        people.push_str("<li class=\"person\">Every sign-in link of this scene is used. Signed-in people sign in again at <a href=\"");
        people.push_str(&esc(&format!("{}/auth/login", site.info.origin)));
        people.push_str("\" target=\"_blank\" rel=\"noopener\">the sign-in page</a>.</li>\n");
    }
    // Each row starts "<kind> to <address>:", which the browser tests read.
    let mut mail = String::new();
    for m in auth.all_messages().iter().rev() {
        mail.push_str(&format!(
            "<li><code>{k}</code> to {t}: <a href=\"{l}\" target=\"_blank\" rel=\"noopener\">Open the link</a></li>\n",
            k = esc(m.kind),
            t = esc(&m.to),
            l = esc(&m.link),
        ));
    }
    if mail.is_empty() {
        mail.push_str(
            "<li class=\"muted\">No message yet. A sign-up on the cell puts its link here.</li>\n",
        );
    }
    drop(auth);
    let now = inner.ports.clock.read().micros();
    let mailbox = crate::maildemo::section_html(&inner);
    let origin = esc(&site.info.origin);
    let public = public_calls_path(&inner)
        .map(|p| {
            format!(
                "<a class=\"tool-link\" data-demo-link=\"public-calls\" href=\"{origin}{p}\" target=\"_blank\" rel=\"noopener\">Public open calls</a>",
                p = esc(&p)
            )
        })
        .unwrap_or_default();
    let scene = scene_html(&inner.scene());
    // Lane m5/polish-access: the bank details of the grant and their
    // hold, so the presenter knows when a release can pass (I-33).
    let bank = scenario::postgrant::bank_status(&inner)
        .map(|b| {
            format!(
                "<p id=\"demo-bank\" class=\"callout callout--info\" data-verified=\"{v}\">{s}</p>\n",
                v = b.verified,
                s = esc(&b.sentence(now))
            )
        })
        .unwrap_or_default();
    // ADR-008 record of lane L37: the demo inbox, with the demo flag only.
    let (inbox_link, inbox_line) = if site.info.demo_signin {
        (
            "<a class=\"tool-link\" data-demo-link=\"inbox\" href=\"/demo/inbox\">Demo inbox</a>",
            "<p class=\"muted\">Every email the cell would send also lands in the <a data-demo-link=\"inbox-line\" href=\"/demo/inbox\">demo inbox</a>, with its link and code.</p>\n",
        )
    } else {
        ("", "")
    };
    let how = if site.info.demo_signin {
        "\u{201c}Sign in\u{201d} opens the person\u{2019}s home page with no passkey. Use one browser profile per person. The name link enrols a passkey instead, and works once."
    } else {
        "Open each name link in its own private window and create a passkey. A link works once."
    };
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>FSTP demo, cell {name}</title>\
<link rel=\"stylesheet\" href=\"/demo/tokens.css\"><link rel=\"stylesheet\" href=\"/demo/front-door.css\"></head><body>\n\
<header class=\"site-header\"><div class=\"topbar\"><span class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\">F</span><span>FSTP demo</span></span>\
<span class=\"topbar-spacer\"></span><nav class=\"demo-tools\" aria-label=\"Demo tools\">{inbox_link}{public}</nav></div></header>\n\
<main id=\"main\" class=\"demo\">\n\
<h1>FSTP demo</h1>\n\
<p class=\"demo-intro\">A test cell with synthetic data only. Nothing here reaches a real person.</p>\n\
<dl class=\"demo-facts\"><div><dt>Scene</dt><dd id=\"demo-scene\">{scene}</dd></div>\
<div><dt>Cell date</dt><dd>{date}</dd></div>\
<div><dt>Cell</dt><dd><a href=\"{origin}/auth/login\" target=\"_blank\" rel=\"noopener\">{origin}</a></dd></div></dl>\n\
<p class=\"muted\">This page does not reload by itself. <a href=\"/demo\">Refresh it</a> to see new people and messages.</p>\n\
{bank}{scenes}\
<section class=\"card demo-section\" aria-labelledby=\"demo-people\"><h2 id=\"demo-people\">People of this scene</h2>\n<ul class=\"people\">\n{people}</ul>\n\
<p class=\"muted\">{how}</p></section>\n\
{controls}\
<section class=\"card demo-section\" aria-labelledby=\"demo-messages\"><h2 id=\"demo-messages\">Messages the cell sent</h2>\n\
{inbox_line}<p class=\"muted\">Platform emails contain identifiers, a timestamp and a link. Newest first. To try one, sign up on the cell with an address such as demo@e2e.invalid, then refresh this page.</p>\n\
<ul class=\"message-list\">\n{mail}</ul></section>\n\
{mailbox}\
</main>\n</body></html>\n",
        name = esc(site.info.name),
        date = esc(&date_time(now)),
        scenes = scenes_html(),
        controls = controls_html(),
    );
    html(body.into_bytes())
}

fn html(bytes: Vec<u8>) -> Response {
    let mut r = Response::with_body(StatusCode::OK, "text/html; charset=utf-8", bytes);
    let _ = r.headers.try_insert("cache-control", "no-store");
    let _ = r.headers.try_insert(
        "content-security-policy",
        "default-src 'none'; style-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
    );
    let _ = r.headers.try_insert("x-content-type-options", "nosniff");
    let _ = r.headers.try_insert("referrer-policy", "no-referrer");
    r
}

/// What a captured message is, in the words of the demo inbox.
fn mail_label(kind: &str) -> &str {
    match kind {
        "signup" => "Sign-up link",
        "magic" => "Sign-in link",
        "passkey_link" => "Passkey link",
        "admin_invitation" => "Tenant admin invitation",
        "invitation" => "Role invitation",
        other => other,
    }
}

/// `GET /demo/inbox` (ADR-008 record of lane L37): every message the demo
/// cell captured instead of sending, newest first, with its link and, for
/// a registration email, its 6-digit code. A plain page with no script,
/// on the front door's rules. Only a cell started with `--demo-signin`
/// serves it.
fn inbox(site: &Site) -> Response {
    let inner = site.inner();
    let mut rows = String::new();
    for m in lock(&inner.auth).all_messages().iter().rev() {
        let code = m
            .code
            .as_deref()
            .map(|c| {
                format!(
                    "<p>Or type the code <strong data-demo-code>{}</strong> on the sign-up page.</p>\n",
                    esc(c)
                )
            })
            .unwrap_or_default();
        rows.push_str(&format!(
            "<li class=\"card\" data-demo-mail=\"{k}\"><p><strong>{l}</strong> to <span data-demo-to>{t}</span></p>\n\
<p><a class=\"btn btn--primary\" data-demo-mail-link href=\"{href}\" target=\"_blank\" rel=\"noopener\">Open the link</a></p>\n{code}</li>\n",
            k = esc(m.kind),
            l = esc(mail_label(m.kind)),
            t = esc(&m.to),
            href = esc(&m.link),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<li id=\"demo-inbox-empty\">No message yet. Ask for a link on the cell, then refresh this page.</li>\n");
    }
    let origin = esc(&site.info.origin);
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Demo inbox, cell {name}</title>\
<link rel=\"stylesheet\" href=\"/demo/tokens.css\"><link rel=\"stylesheet\" href=\"/demo/front-door.css\"></head><body>\n\
<header class=\"site-header\"><div class=\"topbar\"><span class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\">F</span><span>FSTP demo</span></span>\
<span class=\"topbar-spacer\"></span><nav class=\"demo-tools\" aria-label=\"Demo tools\"><a class=\"tool-link\" href=\"/demo\">Back to the demo page</a></nav></div></header>\n\
<main id=\"main\" class=\"demo\">\n\
<h1>Demo inbox</h1>\n\
<p>The demo cell sends no email. Every email it would send lands here instead: a sign-up link and its code, a sign-in link, a passkey link or an invitation. Open a link to go on as the person it was sent to.</p>\n\
<p>To try it, open <a href=\"{origin}/auth/login\" target=\"_blank\" rel=\"noopener\">the sign-in page</a> or <a href=\"{origin}/auth/signup\" target=\"_blank\" rel=\"noopener\">the sign-up page</a>, give a synthetic address such as demo@e2e.invalid, choose \"Send me a link\", then <a href=\"/demo/inbox\">refresh this page</a>. Newest first.</p>\n\
<ul id=\"demo-inbox\" class=\"people\">\n{rows}</ul>\n\
</main>\n</body></html>\n",
        name = esc(site.info.name),
    );
    html(body.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::{date_time, esc, relative};

    /// One day of the cell clock in microseconds.
    const DAY: i64 = 86_400_000_000;

    /// 2026-10-30T09:00:00Z, the demo cell's first reading.
    const NOW: i64 = 1_793_350_800_000_000;

    /// The front door shows a clock reading as a date, never as a count.
    #[test]
    fn date_time_reads_as_a_date() {
        assert_eq!(date_time(NOW), "30 October 2026, 09:00 UTC");
        assert_eq!(date_time(0), "1 January 1970, 00:00 UTC");
        // A leap day, and a reading before 1970.
        assert_eq!(
            date_time(1_709_164_800_000_000),
            "29 February 2024, 00:00 UTC"
        );
        assert_eq!(date_time(-DAY), "31 December 1969, 00:00 UTC");
    }

    /// Dates near the cell's now read relative to it.
    #[test]
    fn relative_reads_from_the_cell_date() {
        assert_eq!(relative(NOW, NOW), "today at 09:00");
        assert_eq!(relative(NOW + DAY, NOW), "tomorrow at 09:00");
        assert_eq!(relative(NOW - DAY, NOW), "yesterday at 09:00");
        assert_eq!(
            relative(NOW + 14 * DAY, NOW),
            "in 14 days, on 13 November 2026"
        );
        assert_eq!(
            relative(NOW - 7 * DAY, NOW),
            "7 days ago, on 23 October 2026"
        );
    }

    /// The page escapes every value it shows.
    #[test]
    fn demo_page_escapes_html() {
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }
}
