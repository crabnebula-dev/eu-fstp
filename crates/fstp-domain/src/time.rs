//! Timestamps and day counts (design section 2.2).
//!
//! - `decide` never reads a clock. The shell reads it once per command and
//!   passes the instant in the command context.
//! - Guards only compare times, which keeps the reduced model clock sound.
//! - A call deadline is a UTC instant plus its IANA zone name as text. M2
//!   does not interpret zones. Working days (P-08, P-40) belong to M6.

/// Microseconds in one day of 86 400 seconds.
pub const MICROS_PER_DAY: i64 = 86_400_000_000;

/// A UTC instant in microseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The instant `micros` microseconds after the Unix epoch.
    pub const fn from_micros(micros: i64) -> Timestamp {
        Timestamp(micros)
    }

    /// Microseconds since the Unix epoch.
    pub const fn micros(self) -> i64 {
        self.0
    }

    /// This instant plus `d` whole days of 86 400 seconds, or `None` on overflow.
    /// The stage 2 window closes at `opened_at` plus P-07 days this way.
    pub const fn checked_add_days(self, d: Days) -> Option<Timestamp> {
        // A u16 day count times MICROS_PER_DAY is below 2^63, so only the addition can overflow.
        let span = (d.0 as i64).saturating_mul(MICROS_PER_DAY);
        match self.0.checked_add(span) {
            Some(t) => Some(Timestamp(t)),
            None => None,
        }
    }

    /// The instant one microsecond earlier, or `None` at the minimum.
    /// The reduced model clock jumps to these instants (design section 6.1).
    pub const fn checked_pred(self) -> Option<Timestamp> {
        match self.0.checked_sub(1) {
            Some(t) => Some(Timestamp(t)),
            None => None,
        }
    }
}

/// A whole number of days.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Days(u16);

impl Days {
    /// `n` days.
    pub const fn new(n: u16) -> Days {
        Days(n)
    }

    /// The number of days.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Longest zone name accepted, in bytes.
pub const ZONE_NAME_MAX: usize = 64;

/// An IANA time zone name, kept as text and never interpreted in M2.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZoneName(String);

impl ZoneName {
    /// The zone name `s`, or `None` unless it is 1 to 64 bytes of ASCII
    /// letters, digits, `/`, `_`, `+` or `-`.
    pub fn new(s: &str) -> Option<ZoneName> {
        let ok = !s.is_empty()
            && s.len() <= ZONE_NAME_MAX
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-'));
        if ok {
            Some(ZoneName(s.to_owned()))
        } else {
            None
        }
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A whole number of calendar months.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Months(u8);

impl Months {
    /// `n` months.
    pub const fn new(n: u8) -> Months {
        Months(n)
    }

    /// The number of months.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The days in month `m` of year `y`, or `None` for a month outside 1 to 12.
fn days_in_month(y: i64, m: i64) -> Option<i64> {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if crate::retention::leap(y) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

/// `t` plus `months` calendar months in UTC, at the same time of day. A
/// day the target month lacks, such as 31 April, moves to 00:00 on the
/// first day of the month after. The time of day is dropped there, so a
/// later `t` never gives an earlier result. `None` outside the supported
/// range of years 0 to 9999.
///
/// P-81 measures the minimum open period with it.
/// TODO(legal): confirm that the source rule counts calendar months this
/// way, including the move of a missing day to the next month.
pub fn add_months(t: Timestamp, months: Months) -> Option<Timestamp> {
    let days = t.micros().div_euclid(MICROS_PER_DAY);
    let time = t.micros().rem_euclid(MICROS_PER_DAY);
    let (y, m, d) = crate::retention::civil_from_days(days)?;
    // Months since year 0, so the year and month follow from one division.
    let index = y
        .checked_mul(12)?
        .checked_add(m.checked_sub(1)?)?
        .checked_add(i64::from(months.get()))?;
    let (y2, m2) = (index.div_euclid(12), index.rem_euclid(12).checked_add(1)?);
    let (y2, m2, d2, time) = if d <= days_in_month(y2, m2)? {
        (y2, m2, d, time)
    } else if m2 == 12 {
        (y2.checked_add(1)?, 1, 1, 0)
    } else {
        (y2, m2.checked_add(1)?, 1, 0)
    };
    let days2 = crate::retention::days_from_civil(y2, m2, d2)?;
    days2
        .checked_mul(MICROS_PER_DAY)?
        .checked_add(time)
        .map(Timestamp::from_micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The instant of `y-m-d` at `micros` after midnight UTC.
    fn at(y: i64, m: i64, d: i64, micros: i64) -> Timestamp {
        let days = crate::retention::days_from_civil(y, m, d).unwrap_or(i64::MIN);
        Timestamp::from_micros(days.saturating_mul(MICROS_PER_DAY).saturating_add(micros))
    }

    #[test]
    fn p81_add_months_keeps_the_day_and_time() {
        assert_eq!(
            add_months(at(2026, 3, 15, 7), Months::new(2)),
            Some(at(2026, 5, 15, 7))
        );
        assert_eq!(
            add_months(at(2026, 11, 30, 0), Months::new(2)),
            Some(at(2027, 1, 30, 0))
        );
    }

    #[test]
    fn p81_add_months_zero_is_the_same_instant() {
        let t = at(2026, 12, 31, 5);
        assert_eq!(add_months(t, Months::new(0)), Some(t));
    }

    #[test]
    fn p81_add_months_moves_a_missing_day_to_the_next_month() {
        assert_eq!(
            add_months(at(2026, 12, 31, 1), Months::new(2)),
            Some(at(2027, 3, 1, 0))
        );
        assert_eq!(
            add_months(at(2027, 12, 31, 0), Months::new(2)),
            Some(at(2028, 3, 1, 0))
        );
        assert_eq!(
            add_months(at(2027, 12, 29, 0), Months::new(2)),
            Some(at(2028, 2, 29, 0))
        );
        assert_eq!(
            add_months(at(2026, 10, 31, 0), Months::new(1)),
            Some(at(2026, 12, 1, 0))
        );
    }

    #[test]
    fn p81_add_months_refuses_out_of_range() {
        assert_eq!(add_months(at(9999, 12, 1, 0), Months::new(1)), None);
        assert_eq!(
            add_months(Timestamp::from_micros(i64::MAX), Months::new(1)),
            None
        );
    }
}
