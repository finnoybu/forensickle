//! The text logs a Mac still keeps, and two sets of settings beside them.
//!
//! `system_log`: the system log, `/var/log/system.log`, with its older
//! parts beside it compressed as `system.log.0.gz` and so on. One entry
//! for each message.
//!   line                the line the message begins on, counted from 1
//!   time                UTC epoch milliseconds, only where the line
//!                       gives a full time with its distance from UTC
//!   time_text           the time as written. The usual form,
//!                       `Mar  1 09:30:00`, has no year and no zone
//!   time_local          that time with the year worked out from when
//!                       the file was last written, as
//!                       `2024-03-01 09:30:00`: the machine's own clock
//!                       time, not UTC, and empty where it cannot be
//!                       worked out
//!   host                the machine's name as it was then
//!   process, pid        the program that wrote it
//!   message             what it wrote; lines that do not begin with a
//!                       time are more of the message before
//!
//! `time_machine`: `/Library/Preferences/com.apple.TimeMachine.plist`.
//!   record `setting`      each setting, as `setting` and `value`
//!   record `destination`  each place backups go: `destination_id`,
//!                       `volume_name`, `encryption_state`,
//!                       `bytes_used`, `bytes_available`, how many
//!                       backups it holds with the first and the last
//!                       (`snapshots`, `first_snapshot`,
//!                       `last_snapshot`, UTC epoch ms), `last_result`
//!                       (0 for a backup that ended well), and the rest
//!                       in `details`
//!   record `backup`       each backup a destination holds:
//!                       `destination_id` and `backup_date`
//!
//! `periodic`: what the daily, weekly and monthly scripts are set to do
//! and what they last printed.
//!   record `setting`    a line of `/etc/defaults/periodic.conf` or of
//!                       `/etc/periodic.conf`, which overrides it: `setting`
//!                       and `value`, with its `line`
//!   record `run`        one run in `/var/log/daily.out`, `weekly.out`
//!                       or `monthly.out`: `schedule`, the time it
//!                       printed as it began (`time_text`, the
//!                       machine's own clock) and all it printed
//!                       (`text`)

use std::io::{BufRead, BufReader, Read};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

const SYSLOG_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "line",
    "time",
    "time_text",
    "time_local",
    "host",
    "process",
    "pid",
    "message",
    "error",
];

const TIME_MACHINE_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "record",
    "setting",
    "value",
    "destination_id",
    "volume_name",
    "encryption_state",
    "bytes_used",
    "bytes_available",
    "snapshots",
    "first_snapshot",
    "last_snapshot",
    "last_result",
    "backup_date",
    "details",
    "error",
];

const PERIODIC_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "record",
    "schedule",
    "line",
    "setting",
    "value",
    "time_text",
    "text",
    "error",
];

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Days from the start of 1970 to a date.
fn days_to(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// The year and the day of the year's count a time falls on.
fn year_of(milliseconds: i64) -> i64 {
    let days = milliseconds.div_euclid(86_400_000) + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    // The count runs from March, so the first two months are the next year's.
    year + era * 400 + i64::from((5 * of_year + 2) / 153 >= 10)
}

/// `09:30:00` as its three numbers.
fn clock(text: &str) -> Option<(i64, i64, i64)> {
    let mut parts = text.split(':').map(|part| part.parse::<i64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    (parts.next().is_none() && found.0 < 24 && found.1 < 60 && found.2 < 61).then_some(found)
}

/// What a line's beginning gives: the time as written, the time in UTC
/// where it can be told, the month and day and clock where the year is
/// not written, and the rest of the line.
struct Stamp<'a> {
    text: String,
    time: Option<i64>,
    yearless: Option<(i64, i64, (i64, i64, i64))>,
    rest: &'a str,
}

fn stamp(line: &str) -> Option<Stamp<'_>> {
    let mut words = line.splitn(2, ' ');
    let first = words.next()?;
    if let Some(month) = MONTHS.iter().position(|month| *month == first) {
        // `Mar  1 09:30:00 rest`: the day is padded with a space.
        let rest = words.next()?.trim_start();
        let (day, rest) = rest.split_once(' ')?;
        let (time, rest) = rest.split_once(' ')?;
        let day = day
            .parse::<i64>()
            .ok()
            .filter(|day| (1..=31).contains(day))?;
        let time = clock(time)?;
        let text = line[..line.len() - rest.len()].trim_end().to_string();
        return Some(Stamp {
            text,
            time: None,
            yearless: Some((month as i64 + 1, day, time)),
            rest,
        });
    }
    // `2024-03-01T09:30:00.123456-05:00 rest`, as some log keepers write it.
    let (date, hours) = first.split_once('T')?;
    let mut numbers = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (numbers.next()??, numbers.next()??, numbers.next()??);
    let at = hours.rfind(['+', '-', 'Z'])?;
    let (hours, zone) = hours.split_at(at);
    let (hours, fraction) = hours.split_once('.').unwrap_or((hours, ""));
    let (hour, minute, second) = clock(hours)?;
    let offset = if zone == "Z" {
        0
    } else {
        let (zone_hours, zone_minutes) = zone[1..].split_once(':')?;
        let minutes = zone_hours.parse::<i64>().ok()? * 60 + zone_minutes.parse::<i64>().ok()?;
        if zone.starts_with('-') {
            -minutes
        } else {
            minutes
        }
    };
    let thousandths = format!("{fraction:0<3}")[..3].parse::<i64>().unwrap_or(0);
    let time = (days_to(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
        - offset * 60)
        * 1000
        + thousandths;
    Some(Stamp {
        text: first.to_string(),
        time: Some(time),
        yearless: None,
        rest: words.next().unwrap_or(""),
    })
}

/// A file's text, with gzip undone where it is compressed.
fn plain(source: &SourceFile) -> Result<Result<String, String>, ParseError> {
    let bytes = bytes_of(source)?;
    let mut text = Vec::new();
    if bytes.starts_with(&[0x1f, 0x8b]) {
        if let Err(error) = flate2::read::MultiGzDecoder::new(&bytes[..]).read_to_end(&mut text) {
            return Ok(Err(format!(
                "its gzip compression could not be undone: {error}"
            )));
        }
    } else if bytes.starts_with(b"BZh") {
        return Ok(Err("compressed with bzip2, which is not read".to_string()));
    } else {
        text.extend_from_slice(&bytes);
    }
    Ok(Ok(String::from_utf8_lossy(&text).into_owned()))
}

/// Each message of a text log, given to `sink` as it is read; returns how
/// many. Lines that do not begin with a time are more of the message
/// before, or, at the head of a file, a message of their own.
fn each_message(source: &SourceFile, sink: &mut Sink<'_>) -> Result<u64, ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut head = Vec::new();
    source
        .open()
        .map_err(io)?
        .take(6)
        .read_to_end(&mut head)
        .map_err(io)?;
    let packed = head.starts_with(&[0x1f, 0x8b]);
    let xz = head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]);
    if head.starts_with(b"BZh") {
        sink(failed(
            source,
            SYSLOG_FIELDS,
            "compressed with bzip2, which is not read",
        ))?;
        return Ok(1);
    }
    let opened = source.open().map_err(io)?;
    let reader: Box<dyn BufRead + '_> = if packed {
        Box::new(BufReader::new(flate2::read::MultiGzDecoder::new(opened)))
    } else if xz {
        // xz is undone whole; the logs it is used for are the older,
        // rotated parts, which are small.
        let mut plain = Vec::new();
        if let Err(error) = lzma_rs::xz_decompress(&mut BufReader::new(opened), &mut plain) {
            sink(failed(
                source,
                SYSLOG_FIELDS,
                &format!("its xz compression could not be undone: {error}"),
            ))?;
            return Ok(1);
        }
        Box::new(std::io::Cursor::new(plain))
    } else {
        Box::new(BufReader::new(opened))
    };
    // The year a line without one was written in is the year the file
    // was last written, or the one before where that would put the line
    // after the file's end.
    let written = source
        .modified
        .map(|modified| (year_of(modified), modified));
    let mut count = 0;
    let mut pending: Option<Map<String, Value>> = None;
    for (number, read) in reader.split(b'\n').enumerate() {
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(error) => {
                if let Some(done) = pending.take() {
                    sink(Value::Object(done))?;
                    count += 1;
                }
                let why = if packed {
                    format!("its gzip compression could not be undone: {error}")
                } else {
                    format!("reading stopped: {error}")
                };
                sink(failed(source, SYSLOG_FIELDS, why))?;
                return Ok(count + 1);
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let line = text.strip_suffix('\r').unwrap_or(&text);
        let Some(found) = stamp(line) else {
            if line.trim().is_empty() {
                continue;
            }
            match pending.as_mut() {
                Some(before) => {
                    let had = before["message"].as_str().unwrap_or("").to_string();
                    before.insert("message".into(), json!(format!("{had}\n{line}")));
                }
                None => {
                    let mut entry = begin(source, SYSLOG_FIELDS);
                    entry.insert("line".into(), json!(number + 1));
                    entry.insert("message".into(), json!(line));
                    pending = Some(entry);
                }
            }
            continue;
        };
        if let Some(done) = pending.take() {
            sink(Value::Object(done))?;
            count += 1;
        }
        let mut entry = begin(source, SYSLOG_FIELDS);
        entry.insert("line".into(), json!(number + 1));
        entry.insert("time".into(), json!(found.time));
        entry.insert("time_text".into(), json!(found.text));
        if let (Some((month, day, (hour, minute, second))), Some((year, modified))) =
            (found.yearless, written)
        {
            let of = |year: i64| {
                (days_to(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second) * 1000
            };
            // A day's allowance: the line is in the machine's own time
            // and the file's time is in UTC.
            let year = if of(year) > modified + 86_400_000 {
                year - 1
            } else {
                year
            };
            entry.insert(
                "time_local".into(),
                json!(format!(
                    "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
                )),
            );
        }
        // `host program[123]: message`; a line the log's own keeper adds,
        // `--- last message repeated 2 times ---`, has no program.
        let (host, rest) = found.rest.split_once(' ').unwrap_or((found.rest, ""));
        if host.starts_with("---") {
            entry.insert("message".into(), json!(found.rest));
        } else {
            entry.insert("host".into(), json!(host));
            // The program is one word: `name:`, `name[123]:`, or
            // `name[123]` with more before the colon.
            let (tag, message) = rest.split_once(' ').unwrap_or((rest, ""));
            let named = tag
                .strip_suffix(':')
                .or_else(|| tag.ends_with(']').then_some(tag));
            match named.filter(|tag| !tag.is_empty()) {
                Some(tag) => {
                    let (program, after) = tag.split_once('[').unwrap_or((tag, ""));
                    entry.insert("process".into(), json!(program));
                    entry.insert(
                        "pid".into(),
                        json!(after.trim_end_matches(']').parse::<u64>().ok()),
                    );
                    entry.insert("message".into(), json!(message));
                }
                None => {
                    entry.insert("message".into(), json!(rest));
                }
            }
        }
        pending = Some(entry);
    }
    if let Some(done) = pending.take() {
        sink(Value::Object(done))?;
        count += 1;
    }
    Ok(count)
}

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

pub struct SystemLog;

impl Parser for SystemLog {
    fn artifact_id(&self) -> &'static str {
        "system_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        SYSLOG_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            each_message(source, &mut |entry| {
                entries.push(entry);
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

/// Linux's text logs, as a syslog daemon (rsyslog, syslog-ng) writes
/// them: `auth_log` (`auth.log`, `secure`) and `syslog` (`syslog`,
/// `messages`), with the same fields as `system_log`. A machine that
/// keeps its log only in the systemd journal has neither.
pub struct LinuxLog(pub &'static str);

impl Parser for LinuxLog {
    fn artifact_id(&self) -> &'static str {
        self.0
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SYSLOG_FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        let mut messages = 0;
        for source in sources {
            messages += each_message(source, sink)?;
        }
        Ok(json!({ "messages": messages }))
    }
}

pub struct TimeMachine;

impl Parser for TimeMachine {
    fn artifact_id(&self) -> &'static str {
        "time_machine"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        TIME_MACHINE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let list = match plist::read(&bytes_of(source)?) {
                Ok(list) => list,
                Err(why) => {
                    entries.push(failed(source, TIME_MACHINE_FIELDS, why));
                    continue;
                }
            };
            let record = |kind: &str| -> Map<String, Value> {
                let mut entry = begin(source, TIME_MACHINE_FIELDS);
                entry.insert("record".into(), json!(kind));
                entry
            };
            for (name, value) in list.pairs() {
                if name == "Destinations" {
                    continue;
                }
                let mut entry = record("setting");
                entry.insert("setting".into(), json!(name));
                entry.insert("value".into(), value.to_json());
                entries.push(Value::Object(entry));
            }
            for place in list
                .get("Destinations")
                .map(Plist::list)
                .unwrap_or_default()
            {
                let mut entry = record("destination");
                let text = |name: &str| place.get(name).and_then(Plist::text);
                let number = |name: &str| place.get(name).and_then(Plist::integer);
                entry.insert("destination_id".into(), json!(text("DestinationID")));
                entry.insert("volume_name".into(), json!(text("LastKnownVolumeName")));
                entry.insert(
                    "encryption_state".into(),
                    json!(text("LastKnownEncryptionState")),
                );
                entry.insert("bytes_used".into(), json!(number("BytesUsed")));
                entry.insert("bytes_available".into(), json!(number("BytesAvailable")));
                entry.insert("last_result".into(), json!(number("RESULT")));
                if let Some(dates) = place.get("SnapshotDates") {
                    let times: Vec<i64> = dates.list().iter().filter_map(Plist::time).collect();
                    entry.insert("snapshots".into(), json!(dates.list().len()));
                    entry.insert("first_snapshot".into(), json!(times.iter().min()));
                    entry.insert("last_snapshot".into(), json!(times.iter().max()));
                }
                let known = [
                    "DestinationID",
                    "LastKnownVolumeName",
                    "LastKnownEncryptionState",
                    "BytesUsed",
                ];
                let known = [&known[..], &["BytesAvailable", "RESULT", "SnapshotDates"]].concat();
                let rest: Map<String, Value> = place
                    .pairs()
                    .iter()
                    .filter(|(name, _)| !known.contains(&name.as_str()))
                    .map(|(name, value)| (name.clone(), value.to_json()))
                    .collect();
                if !rest.is_empty() {
                    entry.insert("details".into(), Value::Object(rest));
                }
                entries.push(Value::Object(entry));
                for when in place
                    .get("SnapshotDates")
                    .map(Plist::list)
                    .unwrap_or_default()
                {
                    let mut entry = record("backup");
                    entry.insert("destination_id".into(), json!(text("DestinationID")));
                    entry.insert("backup_date".into(), json!(when.time()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

/// Whether a line is what `date` prints: `Mon Mar  4 03:15:00 EST 2024`.
fn is_date(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    words.len() == 6
        && DAYS.contains(&words[0])
        && MONTHS.contains(&words[1])
        && words[2].parse::<u8>().is_ok()
        && clock(words[3]).is_some()
        && words[5].len() == 4
        && words[5].parse::<u16>().is_ok()
}

pub struct Periodic;

impl Parser for Periodic {
    fn artifact_id(&self) -> &'static str {
        "periodic"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        PERIODIC_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = match plain(source)? {
                Ok(text) => text,
                Err(why) => {
                    entries.push(failed(source, PERIODIC_FIELDS, why));
                    continue;
                }
            };
            let name = file_name(&source.original_path);
            let record = |kind: &str, line: usize| -> Map<String, Value> {
                let mut entry = begin(source, PERIODIC_FIELDS);
                entry.insert("record".into(), json!(kind));
                entry.insert("line".into(), json!(line));
                entry
            };
            if name.contains(".conf") {
                for (number, line) in text.lines().enumerate() {
                    let line = line.trim();
                    let Some((setting, value)) = line.split_once('=') else {
                        continue;
                    };
                    if line.starts_with('#') || setting.contains(' ') {
                        continue;
                    }
                    // What follows the closing quote is a note.
                    let value = match value.strip_prefix('"') {
                        Some(quoted) => quoted.split_once('"').map_or(quoted, |(inside, _)| inside),
                        None => value.split('#').next().unwrap_or("").trim(),
                    };
                    let mut entry = record("setting", number + 1);
                    entry.insert("setting".into(), json!(setting));
                    entry.insert("value".into(), json!(value));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let schedule = name.split('.').next().unwrap_or_default();
            let mut run: Option<(usize, Option<&str>, Vec<&str>)> = None;
            let close = |run: Option<(usize, Option<&str>, Vec<&str>)>,
                         entries: &mut Vec<Value>| {
                let Some((line, time, lines)) = run else {
                    return;
                };
                let mut entry = record("run", line);
                entry.insert("schedule".into(), json!(schedule));
                entry.insert("time_text".into(), json!(time));
                entry.insert("text".into(), json!(lines.join("\n").trim_end()));
                entries.push(Value::Object(entry));
            };
            for (number, line) in text.lines().enumerate() {
                if is_date(line) {
                    close(run.take(), &mut entries);
                    run = Some((number + 1, Some(line.trim()), Vec::new()));
                } else if let Some((_, _, lines)) = run.as_mut() {
                    lines.push(line);
                } else if !line.trim().is_empty() {
                    // Printed before any run said when it began.
                    run = Some((number + 1, None, vec![line]));
                }
            }
            close(run.take(), &mut entries);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build;

    #[test]
    fn each_message_of_the_system_log_is_an_entry() {
        let text = "Mar  1 09:30:00 adas-mac syslogd[101]: ASL Sender Statistics\n\
            Mar  1 09:30:05 adas-mac com.apple.xpc.launchd[1] (org.example.helper): Service exited with abnormal code: 1\n\
            \tand a line of its own\n\
            Mar  1 09:30:09 --- last message repeated 2 times ---\n\
            Dec 31 23:59:59 adas-mac login: started\n\
            2024-03-01T14:30:00.250000-05:00 box sshd[7]: Accepted publickey for ada\n";
        let mut source = SourceFile::from_bytes("/var/log/system.log", text.as_bytes().to_vec());
        // Written on 2 March 2024.
        source.modified = Some(days_to(2024, 3, 2) * 86_400_000);
        let entries = SystemLog.parse(&[source]).unwrap();
        crate::assert_declared_fields("system_log", SystemLog.fields(), &entries);
        assert_eq!(entries.len(), 5);
        let first = &entries[0];
        assert_eq!(
            (&first["host"], &first["process"], &first["pid"]),
            (&json!("adas-mac"), &json!("syslogd"), &json!(101))
        );
        assert_eq!(
            (&first["time_text"], &first["time_local"]),
            (&json!("Mar  1 09:30:00"), &json!("2024-03-01 09:30:00"))
        );
        assert_eq!(
            (&first["time"], &first["line"], &first["message"]),
            (&Value::Null, &json!(1), &json!("ASL Sender Statistics"))
        );
        let second = &entries[1];
        assert_eq!(
            (&second["process"], &second["pid"]),
            (&json!("com.apple.xpc.launchd"), &json!(1))
        );
        assert_eq!(
            second["message"],
            json!("(org.example.helper): Service exited with abnormal code: 1\n\tand a line of its own")
        );
        assert_eq!(
            (&entries[2]["host"], &entries[2]["message"]),
            (
                &Value::Null,
                &json!("--- last message repeated 2 times ---")
            )
        );
        // The last day of a year, in a file written in March, was the year before.
        assert_eq!(
            (&entries[3]["time_local"], &entries[3]["pid"]),
            (&json!("2023-12-31 23:59:59"), &Value::Null)
        );
        assert_eq!(
            (&entries[3]["process"], &entries[3]["message"]),
            (&json!("login"), &json!("started"))
        );
        let last = &entries[4];
        assert_eq!(
            (&last["time"], &last["time_local"]),
            (&json!(1_709_321_400_250_i64), &Value::Null)
        );
        assert_eq!(
            (&last["host"], &last["process"], &last["pid"]),
            (&json!("box"), &json!("sshd"), &json!(7))
        );
    }

    #[test]
    fn a_compressed_part_is_read_and_another_kind_is_said() {
        use std::io::Write;
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        packed
            .write_all(b"Mar  1 09:30:00 adas-mac kernel[0]: up\n")
            .unwrap();
        let entries = SystemLog
            .parse(&[
                SourceFile::from_bytes("/var/log/system.log.0.gz", packed.finish().unwrap()),
                SourceFile::from_bytes("/var/log/system.log.1.bz2", b"BZh91AY".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("system_log", SystemLog.fields(), &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (&entries[0]["process"], &entries[0]["time_local"]),
            (&json!("kernel"), &Value::Null)
        );
        assert!(entries[1]["error"].as_str().unwrap().contains("bzip2"));

        // A part compressed with xz is read too, and a broken one is said.
        let mut xz = Vec::new();
        lzma_rs::xz_compress(
            &mut &b"Mar  1 09:31:00 adas-mac kernel[0]: again\n"[..],
            &mut xz,
        )
        .unwrap();
        let entries = SystemLog
            .parse(&[
                SourceFile::from_bytes("/var/log/system.log.2.xz", xz.clone()),
                SourceFile::from_bytes("/var/log/system.log.3.xz", xz[..12].to_vec()),
            ])
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["message"], "again");
        assert!(entries[1]["error"].as_str().unwrap().contains("xz"));
    }

    #[test]
    fn linux_logs_are_read_as_the_system_log_is() {
        let text = "Mar  1 09:30:00 box sshd[7]: Accepted publickey for ada from 192.0.2.4 port 50000 ssh2\n\
            2024-03-01T09:30:01.123456-05:00 box sudo:      ada : TTY=pts/0 ; PWD=/home/ada ; USER=root ; COMMAND=/usr/bin/id\n\
            2024-03-01T09:30:02.000000+00:00 box kernel: [    1.000000] a line\r\n\
            \tand more of it\n";
        let mut source = SourceFile::from_bytes("/var/log/auth.log", text.as_bytes().to_vec());
        source.modified = Some(days_to(2024, 3, 2) * 86_400_000);
        let mut entries = Vec::new();
        let summary = LinuxLog("auth_log")
            .parse_each(&[source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("auth_log", SYSLOG_FIELDS, &entries);
        assert_eq!(summary, json!({ "messages": 3 }));
        assert_eq!(entries[0]["process"], "sshd");
        assert_eq!(entries[0]["time_local"], "2024-03-01 09:30:00");
        assert_eq!(entries[1]["process"], "sudo");
        assert_eq!(entries[1]["pid"], Value::Null);
        assert_eq!(entries[1]["time"], 1_709_303_401_123_i64);
        assert_eq!(
            entries[1]["message"],
            "     ada : TTY=pts/0 ; PWD=/home/ada ; USER=root ; COMMAND=/usr/bin/id"
        );
        assert_eq!(
            entries[2]["message"],
            "[    1.000000] a line\n\tand more of it"
        );
        assert_eq!(entries[2]["line"], 3);
    }

    #[test]
    fn time_machines_settings_and_destinations_are_entries() {
        let place = build::dict(&[
            (
                "DestinationID",
                build::text("11111111-2222-3333-4444-555555555555"),
            ),
            ("LastKnownVolumeName", build::text("Backups")),
            ("LastKnownEncryptionState", build::text("Encrypted")),
            ("BytesUsed", Plist::Integer(1000)),
            ("BytesAvailable", Plist::Integer(9000)),
            ("RESULT", Plist::Integer(0)),
            (
                "SnapshotDates",
                Plist::List(vec![
                    Plist::Date(Some(1_700_000_000_000)),
                    Plist::Date(Some(1_700_086_400_000)),
                ]),
            ),
            ("ConsistencyScanDate", Plist::Date(Some(1_700_000_000_000))),
        ]);
        let list = build::dict(&[
            ("AutoBackup", Plist::Bool(true)),
            ("SkipPaths", build::texts(&["/Users/ada/Downloads"])),
            ("Destinations", Plist::List(vec![place])),
        ]);
        let source = SourceFile::from_bytes(
            "/Library/Preferences/com.apple.TimeMachine.plist",
            build::binary(&list),
        );
        let entries = TimeMachine
            .parse(&[
                source,
                SourceFile::from_bytes("/x.plist", b"not one".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("time_machine", TimeMachine.fields(), &entries);
        assert_eq!(entries.len(), 6);
        assert_eq!(
            (
                &entries[0]["record"],
                &entries[0]["setting"],
                &entries[0]["value"]
            ),
            (&json!("setting"), &json!("AutoBackup"), &json!(true))
        );
        assert_eq!(entries[1]["value"], json!(["/Users/ada/Downloads"]));
        let place = &entries[2];
        assert_eq!(
            (
                &place["record"],
                &place["volume_name"],
                &place["encryption_state"]
            ),
            (
                &json!("destination"),
                &json!("Backups"),
                &json!("Encrypted")
            )
        );
        assert_eq!(
            (
                &place["bytes_used"],
                &place["bytes_available"],
                &place["last_result"]
            ),
            (&json!(1000), &json!(9000), &json!(0))
        );
        assert_eq!(
            (
                &place["snapshots"],
                &place["first_snapshot"],
                &place["last_snapshot"]
            ),
            (
                &json!(2),
                &json!(1_700_000_000_000_i64),
                &json!(1_700_086_400_000_i64)
            )
        );
        assert!(
            place["details"]["ConsistencyScanDate"].is_number()
                || place["details"]["ConsistencyScanDate"].is_string()
        );
        assert_eq!(
            (
                &entries[3]["record"],
                &entries[3]["destination_id"],
                &entries[3]["backup_date"],
                &entries[4]["backup_date"]
            ),
            (
                &json!("backup"),
                &json!("11111111-2222-3333-4444-555555555555"),
                &json!(1_700_000_000_000_i64),
                &json!(1_700_086_400_000_i64)
            )
        );
        assert!(entries[5]["error"].is_string());
    }

    #[test]
    fn the_periodic_settings_and_runs_are_entries() {
        let settings = "#!/bin/sh\n# What the daily script does\ndaily_output=\"/var/log/daily.out\"\t# where\ndaily_clean_tmps_days=3\nif [ -r x ]; then\n";
        let output = "\nMon Mar  4 03:15:00 EST 2024\n\nRemoving old temporary files:\n\nDisk status:\n/dev/disk1 100\n\nTue Mar  5 03:15:00 EST 2024\n\n-- End of daily output --\n";
        let entries = Periodic
            .parse(&[
                SourceFile::from_bytes("/etc/defaults/periodic.conf", settings.as_bytes().to_vec()),
                SourceFile::from_bytes("/var/log/daily.out", output.as_bytes().to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("periodic", Periodic.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            (
                &entries[0]["setting"],
                &entries[0]["value"],
                &entries[0]["line"]
            ),
            (
                &json!("daily_output"),
                &json!("/var/log/daily.out"),
                &json!(3)
            )
        );
        assert_eq!(
            (&entries[1]["setting"], &entries[1]["value"]),
            (&json!("daily_clean_tmps_days"), &json!("3"))
        );
        let run = &entries[2];
        assert_eq!(
            (&run["record"], &run["schedule"], &run["line"]),
            (&json!("run"), &json!("daily"), &json!(2))
        );
        assert_eq!(run["time_text"], json!("Mon Mar  4 03:15:00 EST 2024"));
        assert_eq!(
            run["text"],
            json!("\nRemoving old temporary files:\n\nDisk status:\n/dev/disk1 100")
        );
        assert_eq!(entries[3]["text"], json!("\n-- End of daily output --"));
    }

    /// Reads the files in the folder `FS_SYSLOG` names and prints counts.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_SYSLOG") else {
            return;
        };
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|file| file.path().is_file())
            .map(|file| {
                let mut source = SourceFile::from_bytes(
                    file.path().to_string_lossy().into_owned(),
                    std::fs::read(file.path()).unwrap(),
                );
                source.modified = file
                    .metadata()
                    .ok()
                    .and_then(|found| found.modified().ok())
                    .and_then(|time| {
                        time.duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .map(|since| since.as_millis() as i64)
                    });
                source
            })
            .collect();
        for (name, entries, fields) in [
            (
                "system_log",
                SystemLog.parse(&sources).unwrap(),
                SystemLog.fields(),
            ),
            (
                "periodic",
                Periodic.parse(&sources).unwrap(),
                Periodic.fields(),
            ),
        ] {
            let filled: Vec<String> = fields
                .iter()
                .skip(9)
                .map(|field| {
                    format!(
                        "{field} {}",
                        entries.iter().filter(|e| !e[*field].is_null()).count()
                    )
                })
                .collect();
            println!("{name}: {} entries: {}", entries.len(), filled.join(", "));
        }
    }
}
