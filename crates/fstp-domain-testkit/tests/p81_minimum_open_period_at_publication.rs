//! P-81: the minimum call open period, checked at publication (issue #102).
//!
//! The open period runs from the later of the publication instant and the
//! call's `opens` to its `deadline`. `PublishCall` is refused under P-81
//! when that period is shorter than P-81 calendar months. A published call
//! cannot be edited (R-PC-02), so publication is the only check.
//!
//! The reference here counts calendar months on its own, by walking a
//! month-length table from 1970, and shares no code with the guard. A day
//! the target month lacks moves to 00:00 on the first day of the month
//! after (interim reading, see the `TODO(legal)` at
//! `fstp_domain::time::add_months`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use fstp_domain::command::{Actor, Command, Ctx, Via};
use fstp_domain::id::{CommandId, DecisionId, PolicyVersionId};
use fstp_domain::oracle::Answers;
use fstp_domain::policy::{OpaqueValue, ParamId, PolicyVersion, head};
use fstp_domain::record::Record;
use fstp_domain::refusal::{Refusal, RefusalDetail, RefusalReason, RuleRef};
use fstp_domain::time::{MICROS_PER_DAY, Timestamp, ZoneName};
use fstp_domain_testkit::r#gen::policy::{eur, opaque, text};
use fstp_domain_testkit::r#gen::review::run_records;
use fstp_domain_testkit::r#gen::roster::{
    Flags, STAFF_DRAFTER, STAFF_PM, SodSetup, Step, T0, call, edit_policy, publish, sod_truth,
};
use fstp_domain_testkit::scenario::Scenario;
use fstp_prop::{Gen, check};

// ---------------------------------------------------------------------------
// Reference calendar
// ---------------------------------------------------------------------------

/// Whether `y` is a Gregorian leap year.
fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days in month `m` (1 to 12) of year `y`.
fn month_len(y: i64, m: i64) -> i64 {
    match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The civil date of `days` since 1970-01-01, by walking years and months.
fn civil(mut days: i64) -> (i64, i64, i64) {
    let mut y = 1970;
    loop {
        let len = if leap(y) { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        y += 1;
    }
    let mut m = 1;
    while days >= month_len(y, m) {
        days -= month_len(y, m);
        m += 1;
    }
    (y, m, days + 1)
}

/// Days since 1970-01-01 of `y-m-d`, by summing year and month lengths.
fn days_of(y: i64, m: i64, d: i64) -> i64 {
    let years: i64 = (1970..y).map(|yy| if leap(yy) { 366 } else { 365 }).sum();
    let months: i64 = (1..m).map(|mm| month_len(y, mm)).sum();
    years + months + d - 1
}

/// The instant of `y-m-d` at `micros` past midnight UTC.
fn at(y: i64, m: i64, d: i64, micros: i64) -> Timestamp {
    Timestamp::from_micros(days_of(y, m, d) * MICROS_PER_DAY + micros)
}

/// The reference: `t` plus `n` calendar months.
fn plus_months(t: Timestamp, n: u8) -> Timestamp {
    let days = t.micros().div_euclid(MICROS_PER_DAY);
    let time = t.micros().rem_euclid(MICROS_PER_DAY);
    let (y, m, d) = civil(days);
    let total = (m - 1) + i64::from(n);
    let (y2, m2) = (y + total / 12, total % 12 + 1);
    if d <= month_len(y2, m2) {
        at(y2, m2, d, time)
    } else if m2 == 12 {
        at(y2 + 1, 1, 1, 0)
    } else {
        at(y2, m2 + 1, 1, 0)
    }
}

// ---------------------------------------------------------------------------
// Scenario
// ---------------------------------------------------------------------------

/// What P-81 holds in the programme's policy.
#[derive(Clone, Copy, Debug)]
enum P81 {
    /// Not set, as no command stores it.
    Absent,
    /// `{"months":n}`.
    Months(u8),
    /// A value the guard cannot read.
    Unreadable,
}

/// The P-81 value of `p`, or `None` when absent.
fn value(p: P81) -> Option<OpaqueValue> {
    match p {
        P81::Absent => None,
        P81::Months(n) => {
            let v = fstp_json::parse(format!(r#"{{"months":{n}}}"#).as_bytes()).unwrap();
            Some(OpaqueValue::from_value(&v).unwrap())
        }
        P81::Unreadable => Some(opaque("two months").unwrap()),
    }
}

/// Puts P-81 `p81` into `policy`.
fn set(policy: &mut PolicyVersion, p81: P81) {
    policy.live.opaque.remove(&ParamId::P81);
    if let Some(v) = value(p81) {
        policy.live.opaque.insert(ParamId::P81, v);
    }
}

/// A programme with P-81 `p81` and one call drafted with `opens` and
/// `deadline`, then approved, all at T0.
fn world(p81: P81, opens: Timestamp, deadline: Timestamp) -> Scenario {
    let mut s = Scenario::new(sod_truth()).unwrap();
    let setup = SodSetup::one(1, &[]);
    for mut step in setup.steps().unwrap() {
        if let Command::CreateProgramme { policy } = &mut step.cmd {
            set(policy, p81);
        }
        run_records(&mut s, &step, T0).unwrap().unwrap();
    }
    let c = call(1);
    let draft = Step::by(
        STAFF_DRAFTER,
        Flags::NONE,
        Command::DraftCall {
            call: c,
            programme: fstp_domain_testkit::r#gen::roster::P1,
            opens,
            deadline,
            deadline_zone: ZoneName::new("Europe/Brussels").unwrap(),
            budget: eur(100_000_000).unwrap(),
            text: text(10_001),
        },
    );
    run_records(&mut s, &draft, T0).unwrap().unwrap();
    let approve = Step::by(
        STAFF_PM,
        Flags::NONE,
        Command::ApproveCallPublication {
            call: c,
            decision: DecisionId::from_raw(1),
        },
    );
    run_records(&mut s, &approve, T0).unwrap().unwrap();
    s
}

/// Publishes the call at `now`: `Ok(true)` when published, `Ok(false)`
/// when refused under P-81, `Err` for any other outcome.
fn publish_at(s: &mut Scenario, now: Timestamp) -> Result<bool, String> {
    match run_records(s, &publish(call(1)), now)? {
        Ok(records) => {
            if records
                .iter()
                .any(|r| matches!(r, Record::CallPublished { .. }))
            {
                Ok(true)
            } else {
                Err(format!("published without CallPublished: {records:?}"))
            }
        }
        Err(r)
            if r.rule == RuleRef::Param(ParamId::P81) && r.reason == RefusalReason::GuardFailed =>
        {
            Ok(false)
        }
        Err(r) => Err(format!("refused for another rule: {r:?}")),
    }
}

/// Two months, the Horizon Europe profile value.
const TWO: P81 = P81::Months(2);

// ---------------------------------------------------------------------------
// Acceptance cases of issue #102
// ---------------------------------------------------------------------------

/// P-81, early publication: published before `opens`, the period runs
/// from `opens`. Exactly two months after `opens` is accepted.
#[test]
fn p81_early_publication_measures_from_opens() {
    let opens = at(2027, 1, 10, 9 * 3_600_000_000);
    let published = at(2026, 12, 20, 0);
    let deadline = at(2027, 3, 10, 9 * 3_600_000_000);
    assert!(publish_at(&mut world(TWO, opens, deadline), published).unwrap());
    // Two months from publication would end earlier, and is not the measure.
    let short = at(2027, 3, 10, 9 * 3_600_000_000 - 1);
    assert!(!publish_at(&mut world(TWO, opens, short), published).unwrap());
}

/// P-81, late publication: published after `opens`, the period runs from
/// publication, so a deadline two months after `opens` is too short.
#[test]
fn p81_late_publication_measures_from_publication() {
    let opens = at(2027, 1, 10, 0);
    let published = at(2027, 1, 25, 12 * 3_600_000_000);
    let from_opens = at(2027, 3, 10, 0);
    assert!(!publish_at(&mut world(TWO, opens, from_opens), published).unwrap());
    let from_publication = at(2027, 3, 25, 12 * 3_600_000_000);
    assert!(publish_at(&mut world(TWO, opens, from_publication), published).unwrap());
}

/// P-81, the exact boundary: a deadline at exactly the later start plus
/// two calendar months is accepted.
#[test]
fn p81_exact_boundary_is_accepted() {
    let opens = at(2027, 2, 1, 0);
    let deadline = at(2027, 4, 1, 0);
    assert!(publish_at(&mut world(TWO, opens, deadline), at(2027, 1, 1, 0)).unwrap());
}

/// P-81, the boundary minus one unit: one month short, and one
/// microsecond short, are both refused.
#[test]
fn p81_boundary_minus_one_unit_is_refused() {
    let opens = at(2027, 2, 1, 0);
    let published = at(2027, 1, 1, 0);
    let one_month_short = at(2027, 3, 1, 0);
    assert!(!publish_at(&mut world(TWO, opens, one_month_short), published).unwrap());
    let one_micro_short = at(2027, 3, 31, MICROS_PER_DAY - 1);
    assert!(!publish_at(&mut world(TWO, opens, one_micro_short), published).unwrap());
}

/// P-81, a missing day: 31 December plus two months is 1 March, never
/// 28 February.
#[test]
fn p81_missing_day_moves_to_the_next_month() {
    let opens = at(2026, 12, 31, 0);
    let published = at(2026, 12, 1, 0);
    assert!(!publish_at(&mut world(TWO, opens, at(2027, 2, 28, 0)), published).unwrap());
    assert!(publish_at(&mut world(TWO, opens, at(2027, 3, 1, 0)), published).unwrap());
}

/// P-81, inspection of issue #102: waiting an hour over a month end never
/// turns a refusal into a publication. 30 and 31 December both give
/// 1 March at 00:00, whatever the hour.
#[test]
fn p81_waiting_over_a_month_end_changes_nothing() {
    let opens = at(2026, 12, 1, 0);
    let hour = MICROS_PER_DAY / 24;
    let instants = [at(2026, 12, 30, 23 * hour), at(2026, 12, 31, 0)];
    for (deadline, want) in [
        (at(2027, 2, 28, 23 * hour), false),
        (at(2027, 3, 1, 0), true),
        (at(2027, 3, 1, 12 * hour), true),
    ] {
        for now in instants {
            let got = publish_at(&mut world(TWO, opens, deadline), now).unwrap();
            assert_eq!(got, want, "deadline {deadline:?}, published {now:?}");
        }
    }
}

/// One generated pair of publication instants around a month end, and a
/// deadline near either boundary: the later one publishes only if the
/// earlier one does.
fn waiting(g: &mut Gen) -> Result<(), String> {
    let n = g.u8_in(1..=4);
    // Half the cases end in February, which lacks up to three days.
    let month = if g.bool() {
        (13 - i64::from(n)) % 12 + 1
    } else {
        i64::from(g.u8_in(1..=12))
    };
    let year = 2026 + i64::from(g.u8_in(0..=3));
    let end = at(year, month, month_len(year, month), 0);
    let near = |g: &mut Gen| end.micros() + g.i64_in(-72..=48) * (MICROS_PER_DAY / 24);
    let (a, b) = (near(g), near(g));
    let (first, later) = (
        Timestamp::from_micros(a.min(b)),
        Timestamp::from_micros(a.max(b)),
    );
    let opens = at(year, month, 1, 0);
    let from = if g.bool() { first } else { later };
    let deadline = Timestamp::from_micros(
        plus_months(from, n).micros() + g.i64_in(-24..=24) * (MICROS_PER_DAY / 24),
    );
    g.note("months", &n);
    g.note("first", &first);
    g.note("later", &later);
    g.note("deadline", &deadline);
    let p = P81::Months(n);
    let at_first = publish_at(&mut world(p, opens, deadline), first)?;
    let at_later = publish_at(&mut world(p, opens, deadline), later)?;
    if at_later && !at_first {
        return Err("waiting turned a refusal into a publication".to_owned());
    }
    Ok(())
}

/// P-81 (issue #102): for one deadline, delaying publication never makes
/// a refused call publishable.
#[test]
fn p81_waiting_never_turns_a_refusal_into_a_publication() {
    check(
        "p81_waiting_never_turns_a_refusal_into_a_publication",
        waiting,
    );
}

/// P-81 zero, under a profile that sets no minimum: no check applies. A
/// one-day call publishes, and so does a call after its deadline.
#[test]
fn p81_zero_sets_no_minimum() {
    let opens = at(2027, 1, 1, 0);
    let deadline = at(2027, 1, 2, 0);
    for now in [at(2026, 12, 1, 0), at(2027, 2, 1, 0)] {
        let mut s = world(P81::Months(0), opens, deadline);
        assert!(publish_at(&mut s, now).unwrap(), "{now:?}");
    }
}

/// The refusal of a P-81 that is missing or does not read. Distinct from a
/// short period, which a later deadline would mend.
fn unreadable() -> Refusal {
    Refusal::new(RuleRef::Param(ParamId::P81), RefusalReason::InvalidValue)
        .naming(RefusalDetail::MinimumOpenPeriodUnreadable)
}

/// P-81 is a member of every policy (David, 2026-12-17): no command stores
/// a version without it, or one whose value does not read.
#[test]
fn p81_policy_without_a_readable_value_is_not_stored() {
    for p in [P81::Absent, P81::Unreadable] {
        let mut s = Scenario::new(sod_truth()).unwrap();
        let mut create = SodSetup::one(1, &[]).steps().unwrap().remove(0);
        let Command::CreateProgramme { policy } = &mut create.cmd else {
            panic!("the setup starts with the programme");
        };
        set(policy, p);
        let got = run_records(&mut s, &create, T0).unwrap();
        assert_eq!(got, Err(unreadable()), "{p:?}");

        let mut s = world(TWO, at(2027, 1, 1, 0), at(2028, 1, 1, 0));
        let p1 = fstp_domain_testkit::r#gen::roster::P1;
        let head = head(&s.state().core, p1).unwrap().clone();
        let edit = edit_policy(&head, PolicyVersionId::from_raw(9_001), |v| set(v, p));
        let got = run_records(&mut s, &edit, T0).unwrap();
        assert_eq!(got, Err(unreadable()), "{p:?}");
    }
}

/// P-81 missing or unreadable in a stored policy: publication fails closed,
/// whatever the deadline. Only a ledger written before the rule holds one.
#[test]
fn p81_stored_policy_without_a_readable_value_refuses_publication() {
    let s = world(TWO, at(2027, 1, 1, 0), at(2028, 1, 1, 0));
    for p in [P81::Absent, P81::Unreadable] {
        let mut entries = s.entries().unwrap();
        for e in &mut entries {
            if let fstp_engine::Record::Core(Record::PolicyVersionRecorded { version, .. }) =
                &mut e.record
            {
                set(version, p);
            }
        }
        let state = fstp_engine::replay(&entries).unwrap().core;
        let ctx = Ctx {
            now: at(2026, 12, 1, 0),
            actor: Actor::Account(STAFF_PM),
            command: CommandId::from_bytes([0x81; 16]),
            via: Via::Web,
            tenant_admin: false,
            second_tenant_admin: None,
            binds_tenant_admin: false,
        };
        let cmd = publish(call(1)).cmd;
        let got = fstp_domain::decide(&state, &cmd, &ctx, &Answers::new());
        assert_eq!(got, Err(unreadable()), "{p:?}");
    }
}

// ---------------------------------------------------------------------------
// Property
// ---------------------------------------------------------------------------

/// One generated case: publication before or after `opens`, and a
/// deadline at, just before, just after or a month before the boundary.
fn case(g: &mut Gen) -> Result<(), String> {
    let n = g.u8_in(0..=4);
    let base = days_of(2026, 6, 1);
    let opens_day = base + i64::from(g.u16_in(0..=1_200));
    let opens = Timestamp::from_micros(
        opens_day * MICROS_PER_DAY + i64::from(g.u32_in(0..=86_399)) * 1_000_000,
    );
    let early = g.bool();
    let shift = i64::from(g.u32_in(0..=90 * 86_400)) * 1_000_000;
    let published = if early {
        Timestamp::from_micros(opens.micros() - shift)
    } else {
        Timestamp::from_micros(opens.micros() + shift)
    };
    let start = published.max(opens);
    let boundary = plus_months(start, n);
    let deadline = match g.weighted(&[3, 3, 2, 2, 2]) {
        0 => boundary,
        1 => Timestamp::from_micros(boundary.micros() - 1),
        2 => Timestamp::from_micros(
            boundary.micros() + i64::from(g.u32_in(1..=40 * 86_400)) * 1_000_000,
        ),
        3 => plus_months(start, n.saturating_sub(1)),
        _ => Timestamp::from_micros(
            boundary.micros() - i64::from(g.u32_in(1..=40 * 86_400)) * 1_000_000,
        ),
    };
    // DraftCall needs a deadline after `opens` (R-PC-01).
    g.assume(deadline > opens);
    g.note("months", &n);
    g.note("opens", &civil(opens.micros().div_euclid(MICROS_PER_DAY)));
    g.note("published", &published);
    g.note("deadline", &deadline);
    // Zero months checks nothing (P-81 NOTE 11).
    let want = n == 0 || deadline >= boundary;
    let mut s = world(P81::Months(n), opens, deadline);
    let got = publish_at(&mut s, published)?;
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "P-81: start {start:?}, boundary {boundary:?}, deadline {deadline:?}: want published {want}, got {got}"
        ))
    }
}

/// P-81 (issue #102): over generated calls, publication succeeds exactly
/// when the deadline is at least P-81 calendar months after the later of
/// publication and `opens`, by an independent calendar reference.
#[test]
fn p81_publication_accepted_exactly_from_the_boundary() {
    check("p81_publication_accepted_exactly_from_the_boundary", case);
}
