//! TeamViewer and AnyDesk: who connected to this machine, and from it,
//! with remote-control programs.
//!
//! Both are sold for remote support and are what an intruder most often
//! leaves behind to get back in, or talks a user into running. Each keeps
//! a short list of connections and a long running log.
//!
//! TeamViewer (`teamviewer`), one entry for each line of each file:
//!   record `incoming`   a line of `Connections_incoming.txt`: someone
//!                       connected to this machine
//!   record `outgoing`   a line of a user's `Connections.txt`: this user
//!                       connected to another machine
//!   record `log`        a line of `TeamViewer<n>_Logfile.log`
//! Entry fields:
//!   source, username, user_sid   the file, and whose profile it is in
//!                       where it is in one
//!   file_created, file_modified, file_accessed
//!                       the file's own times, UTC epoch ms
//!   record
//!   remote_id           the other side's TeamViewer ID
//!   remote_name         the name the other side gave (incoming only)
//!   start_time, end_time  of the connection, UTC epoch ms
//!   local_user          the account the connection was to, or
//!                       made by
//!   connection_type     `RemoteControl`, `FileTransfer` and so on
//!   session_id          the connection's identifier
//!   timestamp           when a log line was written, UTC epoch ms
//!   timestamp_local     the same as the log has it, which is local time
//!   utc_offset          the difference the log itself states, by which
//!                       `timestamp` was worked out; where a log never
//!                       states one, `timestamp` is empty
//!   process_id, thread_id, context   of the line
//!   message             the line's text; lines with no time of their own
//!                       are part of the line before
//!   error               a line of a connection list that could not be read
//!
//! AnyDesk (`anydesk`), one entry for each line of each file:
//!   record `connection`     a line of `connection_trace.txt`
//!   record `file_transfer`  a line of `file_transfer_trace.txt`
//!   record `log`            a line of `ad.trace` or `ad_svc.trace`
//! Entry fields:
//!   source, username, user_sid
//!   file_created, file_modified, file_accessed
//!   record
//!   direction           `Incoming` or `Outgoing`
//!   timestamp           UTC epoch ms: AnyDesk writes its times in UTC
//!   authentication      how an incoming connection was let in: `User`
//!                       (someone at the machine accepted), `Passwd`,
//!                       `Token`, or `REJECTED`
//!   remote_alias, remote_id
//!                       the other side, as an AnyDesk address and number
//!   level, process, process_id, thread_id, fiber, component
//!                       of a log line
//!   message             a log line's text, or a line of another file as
//!                       it is
//!   remote_address      the address a connection came from, where the log
//!                       line gives one
//!   external_address    this machine's own address as AnyDesk's servers
//!                       saw it, where the line gives it
//!   error               a line of the connection list that could not be
//!                       read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::srum::built_ms;
use crate::{ParseError, Parser, SourceFile};

/// Text from a file one byte to a character or two, as each program
/// writes some of its files.
fn text_of(bytes: &[u8]) -> String {
    let body = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
    let wide = body.len() >= 4 && body[1] == 0 && body[3] == 0;
    if wide {
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body)).into_owned()
    }
}

fn file_name(source: &SourceFile) -> String {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn blank(fields: &[&str], source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert("record".into(), json!(record));
    entry
}

/// A time given as its numbers, as UTC epoch ms.
fn time_ms(year: &str, month: &str, day: &str, clock: &str) -> Option<i64> {
    let (whole, fraction) = clock.split_once('.').unwrap_or((clock, ""));
    let whole = if whole.matches(':').count() == 1 {
        format!("{whole}:00")
    } else {
        whole.to_string()
    };
    let millis: i64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
    Some(built_ms(&format!("{year}/{month}/{day}:{whole}"))? + millis)
}

// ---------------------------------------------------------------- TeamViewer

pub struct TeamViewer;

const TEAMVIEWER_FIELDS: [&str; 22] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "record",
    "remote_id",
    "remote_name",
    "start_time",
    "end_time",
    "local_user",
    "connection_type",
    "session_id",
    "timestamp",
    "timestamp_local",
    "utc_offset",
    "process_id",
    "thread_id",
    "context",
    "message",
    "error",
];

/// `02-12-2026 14:15:01`, day first, as UTC epoch ms.
fn day_first(text: &str) -> Option<i64> {
    let (date, clock) = text.trim().split_once(' ')?;
    let mut parts = date.split('-');
    let (day, month, year) = (parts.next()?, parts.next()?, parts.next()?);
    time_ms(year, month, day, clock)
}

/// A list of connections: a line each, its values between tabs. Incoming
/// lines begin with the other side's ID and name; outgoing ones have no
/// name.
fn teamviewer_connections(
    source: &SourceFile,
    incoming: bool,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let record = if incoming { "incoming" } else { "outgoing" };
    for line in text_of(&bytes_of(source)?).lines() {
        let values: Vec<&str> = line.split('\t').map(str::trim).collect();
        if values.iter().all(|value| value.is_empty()) {
            continue;
        }
        let mut entry = blank(&TEAMVIEWER_FIELDS, source, record);
        let named = usize::from(incoming);
        let times = (
            values.get(1 + named).and_then(|text| day_first(text)),
            values.get(2 + named).and_then(|text| day_first(text)),
        );
        if values.len() < 4 + named || times.0.is_none() {
            entry.insert("message".into(), json!(line));
            entry.insert(
                "error".into(),
                json!("the line is not a connection as this list writes one"),
            );
            entries.push(Value::Object(entry));
            continue;
        }
        let text = |index: usize| values.get(index).filter(|value| !value.is_empty());
        entry.insert("remote_id".into(), json!(text(0)));
        if incoming {
            entry.insert("remote_name".into(), json!(text(1)));
        }
        entry.insert("start_time".into(), json!(times.0));
        entry.insert("end_time".into(), json!(times.1));
        entry.insert("local_user".into(), json!(text(3 + named)));
        entry.insert("connection_type".into(), json!(text(4 + named)));
        entry.insert(
            "session_id".into(),
            json!(text(5 + named).map(|id| id.trim_matches(['{', '}']))),
        );
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// `(UTC-5:00)` as the minutes to add to UTC to get the log's time.
fn stated_offset(line: &str) -> Option<(String, i64)> {
    let at = line.find("(UTC")?;
    let text = &line[at + 4..at + line[at..].find(')')?];
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    let (hours, minutes) = rest.split_once(':').unwrap_or((rest, "0"));
    let minutes = hours.parse::<i64>().ok()? * 60 + minutes.parse::<i64>().ok()?;
    Some((format!("UTC{text}"), sign * minutes))
}

/// The running log: a line each, beginning with the local time, the
/// process, the thread and a short mark of where in TeamViewer it is from.
fn teamviewer_log(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let text = text_of(&bytes_of(source)?);
    // The log states how far it is from UTC where each run of TeamViewer
    // begins. Lines before the first statement are taken to be as far.
    let mut offset = text.lines().find_map(stated_offset);
    let first = entries.len();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(stated) = stated_offset(line).filter(|_| line.starts_with("Start:")) {
            offset = Some(stated);
        }
        let mut parts = line.splitn(3, ' ');
        let (date, clock, rest) = (parts.next(), parts.next(), parts.next());
        let when = date.zip(clock).and_then(|(date, clock)| {
            let mut numbers = date.split('/');
            let (year, month, day) = (numbers.next()?, numbers.next()?, numbers.next()?);
            (year.len() == 4).then(|| time_ms(year, month, day, clock))?
        });
        let Some(local) = when else {
            // Part of the line before, which ran over several.
            if let Some(Value::Object(before)) =
                entries.get_mut(first..).and_then(|own| own.last_mut())
            {
                let had = before["message"].as_str().unwrap_or("").to_string();
                before.insert("message".into(), json!(format!("{had}\n{line}")));
            } else if !line.trim().is_empty() {
                let mut entry = blank(&TEAMVIEWER_FIELDS, source, "log");
                entry.insert("message".into(), json!(line));
                entries.push(Value::Object(entry));
            }
            continue;
        };
        let mut entry = blank(&TEAMVIEWER_FIELDS, source, "log");
        entry.insert(
            "timestamp_local".into(),
            json!(format!("{} {}", date.unwrap_or(""), clock.unwrap_or(""))),
        );
        if let Some((name, minutes)) = &offset {
            entry.insert("utc_offset".into(), json!(name));
            entry.insert("timestamp".into(), json!(local - minutes * 60_000));
        }
        let mut rest = rest.unwrap_or("").split_whitespace();
        let (process, thread, context) = (rest.next(), rest.next(), rest.next());
        entry.insert(
            "process_id".into(),
            json!(process.and_then(|p| p.parse::<u64>().ok())),
        );
        entry.insert(
            "thread_id".into(),
            json!(thread.and_then(|t| t.parse::<u64>().ok())),
        );
        entry.insert("context".into(), json!(context));
        // What follows the mark, with its own spacing.
        let message = context
            .and_then(|context| {
                let after = line.find(&format!(" {context} "))? + context.len() + 2;
                line.get(after..)
            })
            .unwrap_or("")
            .trim_start();
        entry.insert("message".into(), json!(message));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for TeamViewer {
    fn artifact_id(&self) -> &'static str {
        "teamviewer"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TEAMVIEWER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(source);
            if name == "connections_incoming.txt" {
                teamviewer_connections(source, true, &mut entries)?;
            } else if name == "connections.txt" {
                teamviewer_connections(source, false, &mut entries)?;
            } else if name.starts_with("teamviewer")
                && name.contains("_logfile")
                && name.ends_with(".log")
            {
                teamviewer_log(source, &mut entries)?;
            }
            // Whatever else is in TeamViewer's folders is collected and
            // not read.
        }
        Ok(entries)
    }
}

// ------------------------------------------------------------------- AnyDesk

pub struct AnyDesk;

const ANYDESK_FIELDS: [&str; 22] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "record",
    "direction",
    "timestamp",
    "authentication",
    "remote_alias",
    "remote_id",
    "level",
    "process",
    "process_id",
    "thread_id",
    "fiber",
    "component",
    "message",
    "remote_address",
    "external_address",
    "error",
];

/// `2026-12-02, 14:31` or `2026-12-02 14:31:08.430`, as UTC epoch ms.
fn year_first(date: &str, clock: &str) -> Option<i64> {
    let mut parts = date.trim_end_matches(',').split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    (year.len() == 4).then(|| time_ms(year, month, day, clock))?
}

/// The list of connections: a line each, its values set apart by runs of
/// spaces.
fn anydesk_list(
    source: &SourceFile,
    record: &str,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    for line in text_of(&bytes_of(source)?).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let values: Vec<&str> = line
            .split("  ")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect();
        let mut entry = blank(&ANYDESK_FIELDS, source, record);
        let when = values.get(1).and_then(|text| {
            let (date, clock) = text.split_once(' ')?;
            year_first(date, clock.trim())
        });
        entry.insert("direction".into(), json!(values.first()));
        entry.insert("timestamp".into(), json!(when));
        if record == "connection" && when.is_some() && values.len() >= 4 {
            entry.insert("authentication".into(), json!(values.get(2)));
            entry.insert("remote_alias".into(), json!(values.get(3)));
            entry.insert("remote_id".into(), json!(values.get(4).or(values.get(3))));
        } else {
            // A file transfer's line, or one that is not as expected, is
            // given whole.
            entry.insert("message".into(), json!(line));
            if record == "connection" {
                entry.insert("direction".into(), Value::Null);
                entry.insert(
                    "error".into(),
                    json!("the line is not a connection as this list writes one"),
                );
            }
        }
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// What follows `marker` in `message`, up to the next space, bracket or
/// full stop at its end.
fn after<'m>(message: &'m str, marker: &str) -> Option<&'m str> {
    let rest = &message[message.find(marker)? + marker.len()..];
    let end = rest.find([' ', '(', ')', ',']).unwrap_or(rest.len());
    Some(rest[..end].trim_end_matches('.')).filter(|found| !found.is_empty())
}

/// The running log: level, date, time, the part of AnyDesk, process and
/// thread, sometimes a fiber, the component, a dash, the text.
fn anydesk_log(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let first = entries.len();
    for line in text_of(&bytes_of(source)?).lines() {
        let line = line.trim_end_matches('\r');
        let parsed = line.split_once(" - ").and_then(|(head, message)| {
            let head: Vec<&str> = head.split_whitespace().collect();
            let when = year_first(head.get(1)?, head.get(2)?)?;
            ((6..=8 + usize::from(head.get(4).is_some_and(|word| word.parse::<u64>().is_err())))
                .contains(&head.len()))
            .then_some((head, when, message))
        });
        // A line that ends at its dash has no text.
        let parsed = parsed.or_else(|| {
            let head: Vec<&str> = line.strip_suffix(" -")?.split_whitespace().collect();
            let when = year_first(head.get(1)?, head.get(2)?)?;
            ((6..=8 + usize::from(head.get(4).is_some_and(|word| word.parse::<u64>().is_err())))
                .contains(&head.len()))
            .then_some((head, when, ""))
        });
        let Some((head, when, message)) = parsed else {
            let text = line.trim();
            // Rows of asterisks set one run of AnyDesk off from the next.
            if text.is_empty() || text.chars().all(|c| c == '*' || c == ' ') {
                continue;
            }
            if let Some(Value::Object(before)) =
                entries.get_mut(first..).and_then(|own| own.last_mut())
            {
                let had = before["message"].as_str().unwrap_or("").to_string();
                before.insert("message".into(), json!(format!("{had}\n{text}")));
            } else {
                let mut entry = blank(&ANYDESK_FIELDS, source, "log");
                entry.insert("message".into(), json!(text));
                entries.push(Value::Object(entry));
            }
            continue;
        };
        let mut entry = blank(&ANYDESK_FIELDS, source, "log");
        entry.insert("level".into(), json!(head[0]));
        entry.insert("timestamp".into(), json!(when));
        entry.insert("process".into(), json!(head[3]));
        // On a Mac the thread's name comes before the process's number,
        // and every word after it is one place further on.
        let named = usize::from(head[4].parse::<u64>().is_err());
        let number = |place: usize| head.get(place + named).and_then(|n| n.parse::<u64>().ok());
        entry.insert("process_id".into(), json!(number(4)));
        entry.insert("thread_id".into(), json!(number(5)));
        // The component is last; a number between it and the thread is
        // the fiber.
        let component = head.last().filter(|_| head.len() >= 7 + named);
        entry.insert("component".into(), json!(component));
        if head.len() == 8 + named {
            entry.insert("fiber".into(), json!(number(6)));
        }
        entry.insert("message".into(), json!(message));
        let remote = after(message, "Accept request from ")
            .or_else(|| after(message, "Accepting from "))
            .or_else(|| {
                after(message, "Connecting to ").filter(|id| id.bytes().all(|b| b.is_ascii_digit()))
            })
            .or_else(|| {
                after(message, "Client-ID: ")
                    .filter(|_| component.is_some_and(|c| c.ends_with("any_socket")))
            });
        entry.insert("remote_id".into(), json!(remote));
        entry.insert(
            "remote_address".into(),
            json!(after(message, "Logged in from ")),
        );
        entry.insert(
            "external_address".into(),
            json!(after(message, "External address: ")),
        );
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for AnyDesk {
    fn artifact_id(&self) -> &'static str {
        "anydesk"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ANYDESK_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(source);
            if name == "connection_trace.txt" {
                anydesk_list(source, "connection", &mut entries)?;
            } else if name == "file_transfer_trace.txt" {
                anydesk_list(source, "file_transfer", &mut entries)?;
            } else if name.ends_with(".trace") {
                anydesk_log(source, &mut entries)?;
            }
            // Settings and caches are collected and not read.
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn declared(fields: &[&str], entries: &[Value]) {
        let mut wanted = fields.to_vec();
        wanted.sort_unstable();
        for entry in entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, wanted);
        }
    }

    /// 2024-03-01 14:15:01 UTC.
    const MARCH_MS: i64 = 1_709_302_501_000;

    #[test]
    fn teamviewers_lists_say_who_connected_and_when() {
        let mut incoming = SourceFile::from_bytes(
            r"C:\Program Files\TeamViewer\Connections_incoming.txt",
            b"\r\n123456789\tHelp Desk\t01-03-2024 14:15:01\t01-03-2024 14:16:27\tada\tRemoteControl\t{4c98e830-0e68-4944-a21f-562080d79c7c}\t\r\nnot a connection\r\n".to_vec(),
        );
        incoming.modified = Some(MARCH_MS + 90_000);
        let outgoing = SourceFile::from_bytes(
            r"C:\Users\ada\AppData\Roaming\TeamViewer\Connections.txt",
            b"987654321\t01-03-2024 14:15:01\t01-03-2024 15:00:00\tada\tFileTransfer\t{aaaa}\r\n"
                .to_vec(),
        );
        let entries = TeamViewer.parse(&[incoming, outgoing]).unwrap();
        declared(&TEAMVIEWER_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(first["record"], "incoming");
        assert_eq!(first["username"], Value::Null);
        assert_eq!(first["file_modified"], MARCH_MS + 90_000);
        assert_eq!(first["file_created"], Value::Null);
        assert_eq!(first["remote_id"], "123456789");
        assert_eq!(first["remote_name"], "Help Desk");
        assert_eq!(first["start_time"], MARCH_MS);
        assert_eq!(first["end_time"], MARCH_MS + 86_000);
        assert_eq!(first["local_user"], "ada");
        assert_eq!(first["connection_type"], "RemoteControl");
        assert_eq!(first["session_id"], "4c98e830-0e68-4944-a21f-562080d79c7c");
        assert_eq!(first["error"], Value::Null);
        assert!(entries[1]["error"].is_string());
        assert_eq!(entries[1]["message"], "not a connection");
        let out = &entries[2];
        assert_eq!(out["record"], "outgoing");
        assert_eq!(out["username"], "ada");
        assert_eq!(out["remote_id"], "987654321");
        assert_eq!(out["remote_name"], Value::Null);
        assert_eq!(out["start_time"], MARCH_MS);
        assert_eq!(out["connection_type"], "FileTransfer");
        assert_eq!(out["session_id"], "aaaa");
    }

    #[test]
    fn teamviewers_log_is_put_on_utc_by_the_difference_it_states() {
        let log = "2024/03/01 09:15:00.500 27104       5180  0   Logger started.\r\n\
                   2024/03/01 09:15:01.000 27104      12684 S0   \r\n\
                   Start:              2024/03/01 09:15:01.000 (UTC-5:00)\r\n\
                   Version:            15.83.7 (64-bit)\r\n\
                   2024/03/01 09:15:02.250 35256      14516 G1   Local TCP connection  established\r\n";
        let source = SourceFile::from_bytes(
            r"C:\Program Files\TeamViewer\TeamViewer15_Logfile.log",
            log.as_bytes().to_vec(),
        );
        let entries = TeamViewer.parse(std::slice::from_ref(&source)).unwrap();
        declared(&TEAMVIEWER_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        // The first line is before the log says how far it is from UTC,
        // and is taken to be as far.
        assert_eq!(entries[0]["timestamp"], MARCH_MS - 500);
        assert_eq!(entries[0]["timestamp_local"], "2024/03/01 09:15:00.500");
        assert_eq!(entries[0]["utc_offset"], "UTC-5:00");
        assert_eq!(entries[0]["process_id"], 27104);
        assert_eq!(entries[0]["thread_id"], 5180);
        assert_eq!(entries[0]["context"], "0");
        assert_eq!(entries[0]["message"], "Logger started.");
        // Lines with no time of their own belong to the line before.
        assert_eq!(
            entries[1]["message"],
            "\nStart:              2024/03/01 09:15:01.000 (UTC-5:00)\nVersion:            15.83.7 (64-bit)"
        );
        assert_eq!(entries[2]["context"], "G1");
        assert_eq!(entries[2]["message"], "Local TCP connection  established");
        assert_eq!(entries[2]["timestamp"], MARCH_MS + 1_250);

        // A log that never says is not guessed at.
        let bare = SourceFile::from_bytes(
            r"C:\Program Files\TeamViewer\TeamViewer15_Logfile_OLD.log",
            b"2024/03/01 09:15:00.500 1 2 S0 x\n".to_vec(),
        );
        let entries = TeamViewer.parse(&[bare]).unwrap();
        assert_eq!(entries[0]["timestamp"], Value::Null);
        assert_eq!(entries[0]["timestamp_local"], "2024/03/01 09:15:00.500");
        assert_eq!(
            stated_offset("x (UTC+5:30)"),
            Some(("UTC+5:30".to_string(), 330))
        );
        // And what is not one of TeamViewer's logs is passed over.
        let other = SourceFile::from_bytes(
            r"C:\Program Files\TeamViewer\CopyRights.txt",
            b"words".to_vec(),
        );
        assert!(TeamViewer.parse(&[other]).unwrap().is_empty());
    }

    #[test]
    fn anydesks_list_and_log_say_who_connected_how_and_from_where() {
        let list = "Incoming    2024-03-01, 14:15    User                              424242424    424242424\r\n\
                    Outgoing    2024-03-01, 14:15    Passwd    desk@ad    111111111\r\n\
                    nonsense\r\n";
        let trace = " * * * * * * * * *\r\n\
            \x20  info 2024-03-01 14:15:01.250       lsvc  36064  36984   12                anynet.any_socket - Accept request from 424242424 (via relay).\r\n\
            \x20  info 2024-03-01 14:15:01.300       lsvc  36064  36984   11                anynet.relay_conn - External address: 203.0.113.9:57172.\r\n\
            \x20  info 2024-03-01 14:15:01.400       lsvc  36064  36984   10            anynet.connection_mgr - New user data. Client-ID: 999999999.\r\n\
            \x20  auth 2024-03-01 14:15:02.000       lsvc  36064   2992                          app.session - 3: Authenticated by local user (elevated).\r\n\
            \x20  info 2024-03-01 14:15:03.000       lsvc  36064  36984   29                anynet.any_socket - Logged in from 198.51.100.7:4711 on relay 1a2b.\r\n\
            and a line of its own\r\n";
        let sources = [
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Roaming\AnyDesk\connection_trace.txt",
                wide(list),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Roaming\AnyDesk\ad.trace",
                trace.as_bytes().to_vec(),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Roaming\AnyDesk\user.conf",
                b"ad.x=1".to_vec(),
            ),
        ];
        let entries = AnyDesk.parse(&sources).unwrap();
        declared(&ANYDESK_FIELDS, &entries);
        assert_eq!(entries.len(), 8);
        let first = &entries[0];
        assert_eq!(first["record"], "connection");
        assert_eq!(first["username"], "ada");
        assert_eq!(first["direction"], "Incoming");
        assert_eq!(first["timestamp"], MARCH_MS - 1_000);
        assert_eq!(first["authentication"], "User");
        assert_eq!(first["remote_alias"], "424242424");
        assert_eq!(first["remote_id"], "424242424");
        assert_eq!(entries[1]["direction"], "Outgoing");
        assert_eq!(entries[1]["remote_alias"], "desk@ad");
        assert_eq!(entries[1]["remote_id"], "111111111");
        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["message"], "nonsense");

        let accept = &entries[3];
        assert_eq!(accept["record"], "log");
        assert_eq!(accept["level"], "info");
        assert_eq!(accept["timestamp"], MARCH_MS + 250);
        assert_eq!(accept["process"], "lsvc");
        assert_eq!(
            (
                &accept["process_id"],
                &accept["thread_id"],
                &accept["fiber"]
            ),
            (&json!(36064), &json!(36984), &json!(12))
        );
        assert_eq!(accept["component"], "anynet.any_socket");
        assert_eq!(
            accept["message"],
            "Accept request from 424242424 (via relay)."
        );
        assert_eq!(accept["remote_id"], "424242424");
        assert_eq!(entries[4]["external_address"], "203.0.113.9:57172");
        // This machine's own number is not the other side's.
        assert_eq!(entries[5]["remote_id"], Value::Null);
        let auth = &entries[6];
        assert_eq!(auth["level"], "auth");
        assert_eq!(auth["fiber"], Value::Null);
        assert_eq!(auth["component"], "app.session");
        assert_eq!(entries[7]["remote_address"], "198.51.100.7:4711");
        assert_eq!(
            entries[7]["message"],
            "Logged in from 198.51.100.7:4711 on relay 1a2b.\nand a line of its own"
        );
    }

    #[test]
    fn a_mac_writes_the_threads_name_into_a_log_line() {
        let trace = "   info 2026-01-02 03:04:05.250        hub   main  40123 7340032                                  main - * Version 9.0.0\n\
            \x20  info 2026-01-02 03:04:06.000       back   wrk1  40124 7340040   12           anynet.any_socket - Accept request from 424242424 (via relay).\n";
        let entries = AnyDesk
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/.anydesk/anydesk.trace",
                trace.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("anydesk", AnyDesk.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (&first["process"], &first["process_id"], &first["thread_id"]),
            (&json!("hub"), &json!(40123), &json!(7_340_032))
        );
        assert_eq!(
            (&first["component"], &first["fiber"], &first["username"]),
            (&json!("main"), &Value::Null, &json!("ada"))
        );
        let second = &entries[1];
        assert_eq!(
            (
                &second["process_id"],
                &second["fiber"],
                &second["component"]
            ),
            (&json!(40124), &json!(12), &json!("anynet.any_socket"))
        );
        assert_eq!(second["remote_id"], json!("424242424"));
    }

    /// Reads the files a program keeps in the folder `FS_REMOTE` names,
    /// and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_REMOTE") else {
            return;
        };
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|file| file.path().is_file())
            .map(|file| {
                SourceFile::from_bytes(
                    file.path().to_string_lossy().into_owned(),
                    std::fs::read(file.path()).unwrap(),
                )
            })
            .collect();
        for (name, entries, fields) in [
            (
                "anydesk",
                AnyDesk.parse(&sources).unwrap(),
                AnyDesk.fields(),
            ),
            (
                "teamviewer",
                TeamViewer.parse(&sources).unwrap(),
                TeamViewer.fields(),
            ),
        ] {
            let mut records = std::collections::BTreeMap::new();
            for entry in &entries {
                *records
                    .entry(entry["record"].as_str().unwrap_or("none").to_string())
                    .or_insert(0) += 1;
            }
            let filled: Vec<String> = fields
                .iter()
                .map(|field| {
                    format!(
                        "{field} {}",
                        entries.iter().filter(|e| !e[*field].is_null()).count()
                    )
                })
                .collect();
            println!(
                "{name}: {} entries {records:?}: {}",
                entries.len(),
                filled.join(", ")
            );
        }
    }
}
