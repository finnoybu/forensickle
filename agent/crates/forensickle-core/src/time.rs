//! Timestamps. Everything Forensickle records is UTC epoch milliseconds.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn epoch_ms(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}

pub fn epoch_ms_now() -> i64 {
    epoch_ms(SystemTime::now())
}

/// `YYYYMMDD_HHMMSS` in UTC, for file names.
pub fn utc_stamp(epoch_ms: i64) -> String {
    let (year, month, day, rem) = civil(epoch_ms);
    format!(
        "{year:04}{month:02}{day:02}_{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, for a log.
pub fn utc_iso(epoch_ms: i64) -> String {
    let (year, month, day, rem) = civil(epoch_ms);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        epoch_ms.rem_euclid(1000)
    )
}

/// The year, month and day in UTC, and the seconds into that day.
fn civil(epoch_ms: i64) -> (i64, i64, i64, i64) {
    let secs = epoch_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm), valid for the proleptic
    // Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, rem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(utc_stamp(0), "19700101_000000");
        assert_eq!(utc_stamp(951_782_400_000), "20000229_000000"); // leap day
        assert_eq!(utc_stamp(1_774_318_087_000), "20260324_020807");
        assert_eq!(utc_stamp(1_798_761_599_999), "20261231_235959");
        assert_eq!(utc_stamp(-1), "19691231_235959");
        assert_eq!(utc_iso(1_774_318_087_042), "2026-03-24T02:08:07.042Z");
        assert_eq!(utc_iso(-1), "1969-12-31T23:59:59.999Z");
    }
}
