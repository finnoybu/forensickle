//! Counts of time since 1970, in whichever unit they were written.
//!
//! Programs keep such a count in seconds, milliseconds, microseconds or
//! nanoseconds, and some keep one column in more than one of these over
//! their versions. Every time given in the results is in milliseconds,
//! so each count has to be brought to that.
//!
//! Where the format fixes the unit, the caller passes it ([`of`]). Where
//! it does not, the unit is told from the size of the count
//! ([`guessed`]): a count that falls between the years 1990 and 9999 in
//! one unit falls outside them in every other, so there is one reading
//! or none. A count that is in range in no unit is not a time this can
//! read; none is given, and a note says so, since a date made from it
//! would be an invention.

use crate::notes;

/// The unit a count is in.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Unit {
    Seconds,
    Millis,
    Micros,
    Nanos,
}

/// The first second of 1990 and the last of 9999, as seconds since 1970.
/// Nothing read here was written before the first; the last is what a
/// program writes to mean "never" (a cookie that does not expire).
const FIRST: i64 = 631_152_000;
const LAST: i64 = 253_402_300_799;

const UNITS: [Unit; 4] = [Unit::Seconds, Unit::Millis, Unit::Micros, Unit::Nanos];

impl Unit {
    /// How many of it make a second.
    fn per_second(self) -> i64 {
        match self {
            Unit::Seconds => 1,
            Unit::Millis => 1_000,
            Unit::Micros => 1_000_000,
            Unit::Nanos => 1_000_000_000,
        }
    }

    /// Whether a count in this unit falls in the years that are read.
    fn holds(self, count: i64) -> bool {
        let per = self.per_second();
        // The last year in nanoseconds is past what the count can hold.
        count >= FIRST.saturating_mul(per) && count <= LAST.saturating_mul(per)
    }

    fn to_millis(self, count: i64) -> i64 {
        match self {
            Unit::Seconds => count * 1_000,
            Unit::Millis => count,
            Unit::Micros => count / 1_000,
            Unit::Nanos => count / 1_000_000,
        }
    }
}

/// A count in a known unit, as milliseconds: none if it is outside the
/// years that are read. Nothing is noted, so this also serves to tell
/// whether a number found in a name is a time at all.
pub(crate) fn of(count: i64, unit: Unit) -> Option<i64> {
    unit.holds(count).then(|| unit.to_millis(count))
}

/// The unit a count is in, told from its size.
fn unit_of(count: i64) -> Option<Unit> {
    UNITS.into_iter().find(|unit| unit.holds(count))
}

/// A count in a unit the format does not fix, as milliseconds. A count
/// of zero or less is no time and is passed over; one that is in range
/// in no unit is not given, and a note says that one was left out.
pub(crate) fn guessed(count: i64) -> Option<i64> {
    if count <= 0 {
        return None;
    }
    // The largest count there is would be a day in 2262 as nanoseconds.
    // It is what is written to mean "never", and is not a time.
    if count == i64::MAX {
        out_of_range();
        return None;
    }
    match unit_of(count) {
        Some(unit) => Some(unit.to_millis(count)),
        None => {
            out_of_range();
            None
        }
    }
}

/// As [`guessed`], for a count written with a fraction (seconds and a
/// part of a second, most often). The fraction is kept to the
/// millisecond.
pub(crate) fn guessed_number(count: f64) -> Option<i64> {
    if !count.is_finite() || count <= 0.0 {
        return None;
    }
    // Past what a whole count can hold there is no unit it could be in.
    if count >= i64::MAX as f64 {
        out_of_range();
        return None;
    }
    match unit_of(count as i64) {
        Some(unit) => Some((count * 1_000.0 / unit.per_second() as f64).round() as i64),
        None => {
            out_of_range();
            None
        }
    }
}

fn out_of_range() {
    notes::add(
        "a stored time falls outside the years 1990 to 9999 whether it is read as seconds, \
         milliseconds, microseconds or nanoseconds; no time is given for it",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2023-11-14 22:13:20 UTC.
    const SECONDS: i64 = 1_700_000_000;
    const MILLIS: i64 = SECONDS * 1_000;

    #[test]
    fn a_count_is_read_in_the_unit_its_size_shows() {
        assert_eq!(guessed(SECONDS), Some(MILLIS));
        assert_eq!(guessed(MILLIS + 123), Some(MILLIS + 123));
        assert_eq!(guessed(MILLIS * 1_000 + 123_456), Some(MILLIS + 123));
        assert_eq!(
            guessed(MILLIS * 1_000_000 + 123_456_789),
            Some(MILLIS + 123)
        );
    }

    #[test]
    fn a_count_with_a_fraction_keeps_it() {
        assert_eq!(guessed_number(1_700_000_000.25), Some(MILLIS + 250));
        assert_eq!(guessed_number(MILLIS as f64 + 0.4), Some(MILLIS));
        assert_eq!(guessed_number(f64::NAN), None);
        assert_eq!(guessed_number(-1.5), None);
    }

    #[test]
    fn the_marker_for_never_is_a_time_in_seconds_and_not_one_in_milliseconds() {
        // The last second of 9999, as an old cookie's expiry is written.
        assert_eq!(guessed(LAST), Some(LAST * 1_000));
    }

    #[test]
    fn a_count_in_range_in_no_unit_gives_no_time_and_a_note() {
        let (times, said) = notes::taking(|| {
            [
                // Too small for seconds: 1973.
                guessed(100_000_000),
                // Between the last second read and the first millisecond.
                guessed(400_000_000_000),
                guessed(i64::MAX),
                guessed_number(1.0e30),
            ]
        });
        assert_eq!(times, [None; 4]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("no time is given"));
        // Nothing is said of a count that is no time at all.
        let (times, said) = notes::taking(|| [guessed(0), guessed(-5)]);
        assert_eq!(times, [None; 2]);
        assert!(said.is_empty());
    }

    #[test]
    fn a_count_in_a_fixed_unit_is_not_guessed() {
        assert_eq!(of(MILLIS, Unit::Millis), Some(MILLIS));
        assert_eq!(of(SECONDS, Unit::Seconds), Some(MILLIS));
        assert_eq!(of(MILLIS * 1_000, Unit::Micros), Some(MILLIS));
        assert_eq!(of(MILLIS * 1_000_000, Unit::Nanos), Some(MILLIS));
        // A count of seconds is not a time in milliseconds, and nothing
        // is said of it: it may be no time at all.
        let (time, said) = notes::taking(|| of(SECONDS, Unit::Millis));
        assert_eq!(time, None);
        assert!(said.is_empty());
    }
}
