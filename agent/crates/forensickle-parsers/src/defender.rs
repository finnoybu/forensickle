//! Microsoft Defender's own logs.
//!
//! Two things are kept under `ProgramData\Microsoft\Windows Defender`.
//!
//! `Support\MPLog-*.log` is the engine's running log, written for
//! Microsoft's support staff. It is useful whether or not Defender raised
//! an alert, because it records what the engine looked at: which programs
//! made it scan and the file each spent longest on (which shows a program
//! ran), each detection with the threat's name and the file or command
//! line, memory scans of a process, files it blocked, and the exclusions
//! in force. Every line is an entry. The kinds of line whose layout is
//! known have their parts set out; the rest are kept as text.
//!
//! `Scans\History\Service\DetectionHistory` has a file for each thing
//! Defender detected, which outlasts the alert being cleared from its
//! own history. The file is a run of values one after another, each with
//! its length and its kind before it and filled out to a multiple of
//! eight bytes: numbers, times, identifiers, text, and for each thing the
//! detection was made on, a list of named values (its hashes, its size,
//! when it was first seen). The layout is not published. What each value
//! is has been worked out from its place and from what it holds, on
//! files from one machine, and every value is also given in the order it
//! stands in, so that nothing rests on that alone.
//!
//! Entry fields:
//!   source             the file
//!   record             `log line` or `detection`
//!   line               `log line`: its number in the file
//!   timestamp          `log line`: when, UTC epoch ms. A line that
//!                      continues the one before has none
//!   type               `log line`: what kind of line it is:
//!                      `estimated impact`, `detection add`,
//!                      `detection event`, `ems detection`, `ems scan`,
//!                      `blocked file`, `unsuccessful scan`, `exclusion`,
//!                      `original file name`, `threat command line`,
//!                      `lowfi`, `sdn`, or `other`
//!   text               `log line`: the line as written
//!   process, pid       the program a line is about
//!   path               the file a line is about
//!   sha1, sha256       `log line`: a hash written in the line
//!   details            every part of a line of a known kind, by name
//!   detection_id       `detection`: its identifier, which is also the
//!                      file's name
//!   threat, threat_id  the name Defender gives what it detected, and its
//!                      number for it
//!   resource_type, path   `detection`: what it was detected on: `file`,
//!                      `process`, `regkey`, ... and which. A detection
//!                      on several things has the first here
//!   sha1, sha256, md5  `detection`: of that file, as Defender recorded
//!   file_size          `detection`: its size
//!   detected           `detection`: when Defender first saw it, UTC
//!                      epoch ms
//!   user               `detection`: the account it was detected under
//!   process            `detection`: the program that touched it
//!   times              `detection`: every time in the file, in order.
//!                      Which is which is not established
//!   resources          `detection`: each thing it was detected on, with
//!                      every named value kept about it
//!   values             `detection`: every other value in the file, in
//!                      the order it stands in
//!   file_created, file_modified, size   `detection`: the file's own
//!   error              why a file could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::wer::{iso_time, text_of};
use crate::{ParseError, Parser, SourceFile};

pub struct DefenderLogs;

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

const FIELDS: [&str; 27] = [
    "source",
    "record",
    "line",
    "timestamp",
    "type",
    "text",
    "process",
    "pid",
    "path",
    "threat",
    "threat_id",
    "sha1",
    "sha256",
    "md5",
    "details",
    "detection_id",
    "resource_type",
    "file_size",
    "detected",
    "user",
    "times",
    "resources",
    "values",
    "file_created",
    "file_modified",
    "size",
    "error",
];

fn blank(source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("record".into(), json!(record));
    entry
}

/// The time a line begins with, and how much of the line it takes.
/// `2024-03-01T00:00:00.123Z`, with or without the fraction and the `Z`:
/// both are UTC.
fn stamp(line: &str) -> Option<(i64, usize)> {
    let start = line.len() - line.trim_start().len();
    let rest = &line[start..];
    let bytes = rest.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let mut end = 19;
    if bytes.get(end) == Some(&b'.') {
        end += 1;
        while bytes.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
    }
    let time = iso_time(rest.get(..end)?)?;
    if bytes.get(end) == Some(&b'Z') {
        end += 1;
    }
    Some((time, start + end))
}

/// What stands between `before` and the first `after` that follows it.
fn between<'a>(line: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let from = line.find(before)? + before.len();
    let rest = &line[from..];
    Some(&rest[..rest.find(after)?])
}

/// What follows `before`, as far as the first of `stops` or the line's end.
fn after<'a>(line: &'a str, before: &str, stops: &[char]) -> Option<&'a str> {
    let from = line.find(before)? + before.len();
    let rest = &line[from..];
    Some(&rest[..rest.find(stops).unwrap_or(rest.len())])
}

/// The first run of characters that are not spaces.
fn word(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(' ');
    let end = text.find(' ').unwrap_or(text.len());
    (&text[..end], &text[end..])
}

/// `kind:what` at the start of `text`, where the kind is one word.
fn resource(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix(' ').unwrap_or(text);
    let (kind, what) = text.split_once(':')?;
    (!kind.is_empty() && kind.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .then_some((kind, what))
}

/// A hash of `length` characters written after one of `labels` and then
/// `=`, `:` or a space, in either case.
fn hash_after(line: &str, labels: &[&str], length: usize) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for label in labels {
        let mut from = 0;
        while let Some(at) = lower[from..].find(label) {
            let after = from + at + label.len();
            let rest = &lower[after..];
            let value = rest.trim_start_matches(['=', ':', ' ']);
            let hash = value.get(..length);
            if value.len() != rest.len()
                && hash.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                && !value[length..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                return hash.map(str::to_string);
            }
            from = after;
        }
    }
    None
}

/// The parts of a line about something the driver refused or failed on:
/// the file, the process, and five things after them.
fn filter_parts(line: &str, opening: &str) -> Option<Map<String, Value>> {
    let mut parts = Map::new();
    parts.insert("Path".into(), json!(between(line, opening, " Process: ")?));
    let rest = &line[line.find(" Process: ")?..];
    parts.insert(
        "Process".into(),
        json!(between(rest, " Process: ", ", Status: ")?),
    );
    for (name, label) in [
        ("Status", ", Status: "),
        ("State", ", State: "),
        ("ScanRequest", ", ScanRequest "),
        ("FileId", ", FileId: "),
        ("Reason", ", Reason: "),
    ] {
        parts.insert(name.into(), json!(after(rest, label, &[','])?));
    }
    Some(parts)
}

/// What kind of line this is, and its parts by name. The kinds are tried
/// in this order and the first whose mark is in the line is taken, even
/// if the rest of the line then turns out not to fit it.
fn kind(line: &str) -> (&'static str, Option<Map<String, Value>>) {
    let object = |pairs: Vec<(&str, Option<&str>)>| -> Option<Map<String, Value>> {
        let mut parts = Map::new();
        for (name, value) in pairs {
            parts.insert(name.to_string(), json!(value));
        }
        Some(parts)
    };
    if line.contains("ProcessImageName: ") {
        let parts = (|| {
            // The program's path can hold commas: it ends where the
            // process number or the total begins.
            let end = [", Pid: ", ", TotalTime: "]
                .iter()
                .filter_map(|label| line.find(label))
                .min()?;
            let start = line.find("ProcessImageName: ")? + "ProcessImageName: ".len();
            let impact = line.rfind(", EstimatedImpact: ")?;
            let longest = line.find(", MaxTimeFile: ")? + ", MaxTimeFile: ".len();
            let percent = line[impact + ", EstimatedImpact: ".len()..]
                .split('%')
                .next()?;
            if start > end || longest > impact || percent.is_empty() {
                return None;
            }
            object(vec![
                ("ProcessImageName", Some(&line[start..end])),
                ("Pid", after(line, ", Pid: ", &[','])),
                ("TotalTime", after(line, ", TotalTime: ", &[','])),
                ("Count", after(line, ", Count: ", &[','])),
                ("MaxTime", after(line, ", MaxTime: ", &[','])),
                ("MaxTimeFile", Some(&line[longest..impact])),
                ("EstimatedImpact", Some(percent)),
            ])
        })();
        return ("estimated impact", parts);
    }
    if let Some(at) = line.find("DETECTION_ADD") {
        let parts = (|| {
            let rest = &line[at + "DETECTION_ADD".len()..];
            // An optional number after a `#`.
            let rest = match rest.strip_prefix('#') {
                Some(numbered) => numbered.trim_start_matches(|c: char| c.is_ascii_digit()),
                None => rest,
            };
            let (threat, rest) = word(rest.strip_prefix(' ')?);
            let (resource_type, what) = resource(rest)?;
            let what = what.split(" PropBag [").next()?;
            object(vec![
                ("ThreatName", Some(threat)),
                ("ResourceType", Some(resource_type)),
                ("Resource", Some(what)),
            ])
        })();
        return ("detection add", parts);
    }
    if let Some(at) = line.find("DETECTIONEVENT ") {
        let parts = (|| {
            let (source, rest) = word(&line[at + "DETECTIONEVENT ".len()..]);
            let (threat, rest) = word(rest);
            if source.is_empty() || threat.is_empty() {
                return None;
            }
            let what = resource(rest).map(|(kind, what)| (kind, what.split(';').next()));
            object(vec![
                ("Source", Some(source)),
                ("ThreatName", Some(threat)),
                ("ResourceType", what.map(|(kind, _)| kind)),
                ("Resource", what.and_then(|(_, what)| what)),
            ])
        })();
        return ("detection event", parts);
    }
    if line.contains("EMS detection: ") {
        let parts = (|| {
            object(vec![
                ("ThreatName", Some(between(line, "EMS detection: ", ",")?)),
                ("SigSeq", Some(after(line, ", sigseq=", &[','])?)),
                ("SigSha", after(line, ", sigsha=", &[','])),
                ("Pid", Some(after(line, ", pid=", &[',', ' '])?)),
            ])
        })();
        return ("ems detection", parts);
    }
    if line.contains("EMS scan for process: ") {
        let parts = (|| {
            object(vec![
                (
                    "Process",
                    Some(between(line, "EMS scan for process: ", " pid: ")?),
                ),
                ("Pid", Some(after(line, " pid: ", &[','])?)),
                ("SigSeq", Some(after(line, ", sigseq: ", &[','])?)),
                (
                    "SendMemoryScanReport",
                    Some(after(line, ", sendMemoryScanReport: ", &[','])?),
                ),
                ("ScanSource", Some(after(line, ", source: ", &[',', ' '])?)),
            ])
        })();
        return ("ems scan", parts);
    }
    if line.contains("[Mini-filter] Blocked file: ") {
        return ("blocked file", filter_parts(line, "Blocked file: "));
    }
    if line.contains("[Mini-filter] Unsuccessful scan status: ") {
        return (
            "unsuccessful scan",
            filter_parts(line, "Unsuccessful scan status: "),
        );
    }
    if let Some(at) = line.find("[Exclusion] ") {
        let rest = &line[at + "[Exclusion] ".len()..];
        let parts = rest.rfind(" -> ").and_then(|arrow| {
            object(vec![
                ("Path", Some(&rest[..arrow])),
                ("DevicePath", Some(&rest[arrow + 4..])),
            ])
        });
        return ("exclusion", parts);
    }
    if line.contains("original file name ") {
        let parts = (|| {
            object(vec![
                (
                    "OriginalFileName",
                    Some(between(line, "original file name \"", "\" for \"")?),
                ),
                ("Path", Some(between(line, "\" for \"", "\", hr=")?)),
                ("HResult", after(line, "\", hr=", &[' ', ','])),
            ])
        })();
        return ("original file name", parts);
    }
    for (mark, name) in [("threat: ", "threat command line"), ("lowfi: ", "lowfi")] {
        if let Some(at) = line.find(mark) {
            return (
                name,
                object(vec![("Details", Some(&line[at + mark.len()..]))]),
            );
        }
    }
    if let Some(at) = line.find("SDN") {
        let rest = line[at + 3..].trim_start_matches([':', ' ']);
        let said = rest.len() != line[at + 3..].len() && !rest.is_empty();
        return (
            "sdn",
            said.then(|| object(vec![("Details", Some(rest))]))
                .flatten(),
        );
    }
    ("other", None)
}

fn log(source: &SourceFile, sink: &mut Sink<'_>) -> Result<u64, ParseError> {
    let text = text_of(&bytes_of(source)?);
    let mut lines = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r').trim_start_matches('\u{feff}');
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = blank(source, "log line");
        entry.insert("line".into(), json!(index + 1));
        entry.insert("timestamp".into(), json!(stamp(line).map(|(time, _)| time)));
        entry.insert("text".into(), json!(line));
        let (name, parts) = kind(line);
        entry.insert("type".into(), json!(name));
        if let Some(parts) = parts {
            let part = |names: &[&str]| {
                names
                    .iter()
                    .find_map(|name| parts.get(*name).and_then(Value::as_str))
                    .filter(|value| !value.is_empty())
            };
            entry.insert(
                "process".into(),
                json!(part(&["ProcessImageName", "Process"])),
            );
            entry.insert(
                "pid".into(),
                json!(part(&["Pid"]).and_then(|pid| pid.parse::<u64>().ok())),
            );
            let is_file = parts
                .get("ResourceType")
                .and_then(Value::as_str)
                .is_none_or(|kind| kind.eq_ignore_ascii_case("file"));
            entry.insert(
                "path".into(),
                json!(part(&["Path"]).or_else(|| part(&["Resource"]).filter(|_| is_file))),
            );
            entry.insert("threat".into(), json!(part(&["ThreatName"])));
            entry.insert("details".into(), Value::Object(parts));
        }
        entry.insert(
            "sha1".into(),
            json!(hash_after(line, &["sha-1", "sha1"], 40)),
        );
        entry.insert(
            "sha256".into(),
            json!(hash_after(
                line,
                &["sha-256", "sha256", "sha-2", "sha2"],
                64
            )),
        );
        sink(Value::Object(entry))?;
        lines += 1;
    }
    Ok(lines)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// A count of 100-nanosecond steps since 1601, to UTC epoch ms.
fn windows_time(ticks: u64) -> Option<i64> {
    (ticks > 0 && ticks < 441_481_536_000_000_000)
        .then(|| (ticks / 10_000) as i64 - 11_644_473_600_000)
}

fn wide_text(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn guid_text(b: &[u8]) -> Option<String> {
    if b.len() < 16 {
        return None;
    }
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// The named values kept about one thing a detection was made on: each a
/// name, a kind, and a value whose length the kind decides.
fn named_values(data: &[u8]) -> Map<String, Value> {
    let mut found = Map::new();
    // A short header says how long it is itself.
    let Some(mut at) = u32_at(data, 4).map(|header| 4 + header as usize) else {
        return found;
    };
    while let Some(name_length) = u32_at(data, at).map(|n| n as usize) {
        let Some(name) = data.get(at + 4..at + 4 + name_length) else {
            break;
        };
        let name = wide_text(name);
        at += 4 + name_length;
        let Some(kind) = u32_at(data, at) else { break };
        at += 4;
        let value = match kind {
            3 => {
                let value = u32_at(data, at).map(|n| json!(n));
                at += 4;
                value
            }
            4 => {
                let value = u64_at(data, at).map(|n| {
                    if name.ends_with("Time") {
                        json!(windows_time(n))
                    } else {
                        json!(n)
                    }
                });
                at += 8;
                value
            }
            5 => {
                let value = data.get(at).map(|b| json!(*b != 0));
                at += 1;
                value
            }
            6 => {
                let length = u32_at(data, at).unwrap_or(0) as usize;
                let value = data
                    .get(at + 4..at + 4 + length)
                    .map(|text| json!(wide_text(text)));
                at += 4 + length;
                value
            }
            // A kind not met before: its length is not known, so nothing
            // after it can be found.
            _ => None,
        };
        let Some(value) = value else { break };
        if name.is_empty() || found.len() > 1000 {
            break;
        }
        found.insert(name, value);
    }
    found
}

/// Reads a detection's file onto its entry.
fn detection(data: &[u8], entry: &mut Map<String, Value>) {
    const MAGIC: &str = "Magic.Version:";
    let mut values: Vec<Value> = Vec::new();
    let mut times: Vec<Value> = Vec::new();
    let mut resources: Vec<Map<String, Value>> = Vec::new();
    // Text in the order it comes, apart from what belongs to a resource.
    let mut loose: Vec<String> = Vec::new();
    // How far into the part a mark opens: 1 after the mark, then 2, 3.
    let (mut marks, mut since_mark) = (0u32, 0u32);
    let mut at = 0usize;
    let mut fields = 0;
    while let (Some(length), Some(kind)) = (u32_at(data, at), u32_at(data, at + 4)) {
        let length = length as usize;
        let Some(value) = data.get(at + 8..at + 8 + length) else {
            break;
        };
        fields += 1;
        match kind {
            0x15 => {
                let text = wide_text(value);
                if text.starts_with(MAGIC) {
                    marks += 1;
                    since_mark = 0;
                } else {
                    since_mark += 1;
                    match (marks, since_mark) {
                        // After the first mark, the threat's name.
                        (1, 1) => {
                            entry.insert("threat".into(), json!(text));
                        }
                        // After each later mark, a kind of thing and then
                        // the thing.
                        (2.., 1) => {
                            let mut resource = Map::new();
                            resource.insert("type".into(), json!(text));
                            resource.insert("path".into(), Value::Null);
                            resource.insert("tracking".into(), Value::Null);
                            resources.push(resource);
                        }
                        (2.., 2) => {
                            if let Some(resource) = resources.last_mut() {
                                resource.insert("path".into(), json!(text));
                            }
                        }
                        _ => loose.push(text.clone()),
                    }
                    values.push(json!(text));
                }
            }
            0x28 => {
                let named = named_values(value);
                match resources.last_mut() {
                    Some(resource) if resource["tracking"].is_null() => {
                        resource.insert("tracking".into(), Value::Object(named));
                    }
                    _ => values.push(Value::Object(named)),
                }
            }
            0x0a => {
                let time = u64_at(value, 0).and_then(windows_time);
                times.push(json!(time));
            }
            0x1e => {
                let id = guid_text(value);
                // The first identifier is the detection's own.
                if fields <= 2 {
                    if let Some(id) = &id {
                        entry.insert("detection_id".into(), json!(id));
                    }
                } else {
                    values.push(json!(id));
                }
            }
            0x08 => {
                let number = u64_at(value, 0);
                // The file opens with Defender's number for the threat.
                if fields == 1 {
                    entry.insert("threat_id".into(), json!(number));
                } else {
                    values.push(json!(number));
                }
            }
            _ => values.push(match length {
                4 => json!(u32_at(value, 0)),
                8 => json!(u64_at(value, 0)),
                _ => json!(value.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            }),
        }
        // Each value is filled out to a multiple of eight bytes.
        at += 8 + length.div_ceil(8) * 8;
    }
    if fields == 0 || entry["threat"].is_null() {
        entry.insert(
            "error".into(),
            json!("the file is not laid out as a detection's is"),
        );
        return;
    }
    if let Some(first) = resources.first() {
        entry.insert("resource_type".into(), first["type"].clone());
        entry.insert("path".into(), first["path"].clone());
        let named = |name: &str| first["tracking"].get(name).cloned().unwrap_or(Value::Null);
        entry.insert("sha1".into(), named("ThreatTrackingSha1"));
        entry.insert("sha256".into(), named("ThreatTrackingSha256"));
        entry.insert("md5".into(), named("ThreatTrackingMD5"));
        entry.insert("file_size".into(), named("ThreatTrackingSize"));
        entry.insert("detected".into(), named("ThreatTrackingStartTime"));
    }
    // After the resources: an account, written `MACHINE\name`, and the
    // program, written as a path.
    let is_path = |text: &&String| text.as_bytes().get(1) == Some(&b':') || text.starts_with('\\');
    entry.insert(
        "user".into(),
        json!(loose
            .iter()
            .find(|text| !is_path(text) && text.contains('\\'))),
    );
    entry.insert("process".into(), json!(loose.iter().find(is_path)));
    entry.insert("times".into(), json!(times));
    entry.insert(
        "resources".into(),
        json!(resources.into_iter().map(Value::Object).collect::<Vec<_>>()),
    );
    entry.insert("values".into(), json!(values));
}

impl Parser for DefenderLogs {
    fn artifact_id(&self) -> &'static str {
        "defender_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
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
        let (mut logs, mut lines, mut detections) = (0u64, 0u64, 0u64);
        for source in sources {
            let lower = source.original_path.to_ascii_lowercase().replace('/', "\\");
            let name = lower.rsplit('\\').next().unwrap_or("");
            if name.starts_with("mplog-") {
                lines += log(source, sink)?;
                logs += 1;
            } else if lower.contains("\\detectionhistory\\") {
                let mut entry = blank(source, "detection");
                entry.insert(
                    "detection_id".into(),
                    json!(source.original_path.rsplit(['\\', '/']).next()),
                );
                entry.insert("file_created".into(), json!(source.created));
                entry.insert("file_modified".into(), json!(source.modified));
                entry.insert("size".into(), json!(source.size));
                detection(&bytes_of(source)?, &mut entry);
                sink(Value::Object(entry))?;
                detections += 1;
            }
        }
        Ok(json!({ "logs": logs, "lines": lines, "detection_files": detections }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str =
        r"C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-20240301-000000.log";

    fn wide(text: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    const LINES: &str = "2024-03-01T00:00:00.123Z ProcessImageName: C:\\Tools\\a, b\\tool.exe, Pid: 4321, TotalTime: 950, Count: 12, MaxTime: 400, MaxTimeFile: \\Device\\HarddiskVolume3\\Users\\ada\\x, y.dll, EstimatedImpact: 37%\r\n\
2024-03-01T00:00:01.000Z DETECTION_ADD#2 Trojan:Win32/Example file:C:\\Users\\Public\\tool.exe PropBag [length: 0, data: (null)]\r\n\
2024-03-01T00:00:02 DETECTIONEVENT MPSOURCE_REALTIME HackTool:Win32/Example file:C:\\Users\\Public\\b.exe;process:pid:77;\r\n\
2024-03-01T00:00:03.000Z Engine:EMS detection: Behavior:Win32/Example.A, sigseq=0x0001, sigsha=abcdef, pid=900\r\n\
2024-03-01T00:00:04.000Z Engine:EMS scan for process: powershell.exe pid: 900, sigseq: 0x2, sendMemoryScanReport: 1, source: 3\r\n\
2024-03-01T00:00:05.000Z [Mini-filter] Blocked file: \\Device\\HarddiskVolume3\\x\\bad.exe Process: \\Device\\HarddiskVolume3\\Windows\\explorer.exe, Status: 0xc0000022, State: 0, ScanRequest #55, FileId: 0x1, Reason: OnOpen, IoStatusBlockForNewFile: 0x1\r\n\
2024-03-01T00:00:06.000Z [Exclusion] C:\\Tools -> \\Device\\HarddiskVolume3\\Tools\r\n\
2024-03-01T00:00:07.000Z Internal signature match: original file name \"evil.exe\" for \"C:\\Users\\Public\\tool.exe\", hr=0x0\r\n\
2024-03-01T00:00:08.000Z lowfi: C:\\Windows\\System32\\cmd.exe /c whoami\r\n\
2024-03-01T00:00:09.000Z SDN:Issuing SDN query for C:\\x.exe (sha1=0123456789ABCDEF0123456789abcdef01234567, sha2=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff)\r\n\
2024-03-01T00:00:10.000Z Signature updated via InternalDefinitionUpdateServer\r\n\
   continued without a time\r\n\
\r\n";

    #[test]
    fn every_line_is_an_entry_and_the_known_kinds_are_set_out() {
        let entries = DefenderLogs
            .parse(&[SourceFile::from_bytes(LOG, wide(LINES))])
            .unwrap();
        crate::assert_declared_fields("defender_logs", &FIELDS, &entries);
        assert_eq!(entries.len(), 12);
        let kinds: Vec<&str> = entries
            .iter()
            .map(|e| e["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "estimated impact",
                "detection add",
                "detection event",
                "ems detection",
                "ems scan",
                "blocked file",
                "exclusion",
                "original file name",
                "lowfi",
                "sdn",
                "other",
                "other"
            ]
        );
        let impact = &entries[0];
        assert_eq!(impact["record"], "log line");
        assert_eq!(impact["line"], 1);
        assert_eq!(impact["timestamp"], 1_709_251_200_123i64);
        // A path with a comma in it is taken whole.
        assert_eq!(impact["process"], r"C:\Tools\a, b\tool.exe");
        assert_eq!(impact["pid"], 4321);
        assert_eq!(impact["details"]["TotalTime"], "950");
        assert_eq!(impact["details"]["Count"], "12");
        assert_eq!(
            impact["details"]["MaxTimeFile"],
            r"\Device\HarddiskVolume3\Users\ada\x, y.dll"
        );
        assert_eq!(impact["details"]["EstimatedImpact"], "37");

        let add = &entries[1];
        assert_eq!(add["threat"], "Trojan:Win32/Example");
        assert_eq!(add["path"], r"C:\Users\Public\tool.exe");
        assert_eq!(add["details"]["ResourceType"], "file");

        // A time with no fraction and no Z is still UTC.
        let event = &entries[2];
        assert_eq!(event["timestamp"], 1_709_251_202_000i64);
        assert_eq!(event["details"]["Source"], "MPSOURCE_REALTIME");
        assert_eq!(event["threat"], "HackTool:Win32/Example");
        assert_eq!(event["path"], r"C:\Users\Public\b.exe");

        assert_eq!(entries[3]["threat"], "Behavior:Win32/Example.A");
        assert_eq!(entries[3]["pid"], 900);
        assert_eq!(entries[3]["details"]["SigSha"], "abcdef");
        assert_eq!(entries[4]["process"], "powershell.exe");
        assert_eq!(entries[4]["details"]["ScanSource"], "3");

        let blocked = &entries[5];
        assert_eq!(blocked["path"], r"\Device\HarddiskVolume3\x\bad.exe");
        assert_eq!(
            blocked["process"],
            r"\Device\HarddiskVolume3\Windows\explorer.exe"
        );
        assert_eq!(blocked["details"]["Status"], "0xc0000022");
        assert_eq!(blocked["details"]["ScanRequest"], "#55");
        assert_eq!(blocked["details"]["Reason"], "OnOpen");

        assert_eq!(entries[6]["path"], r"C:\Tools");
        assert_eq!(
            entries[6]["details"]["DevicePath"],
            r"\Device\HarddiskVolume3\Tools"
        );
        assert_eq!(entries[7]["details"]["OriginalFileName"], "evil.exe");
        assert_eq!(entries[7]["path"], r"C:\Users\Public\tool.exe");
        assert_eq!(
            entries[8]["details"]["Details"],
            r"C:\Windows\System32\cmd.exe /c whoami"
        );
        let sdn = &entries[9];
        assert_eq!(sdn["sha1"], "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(
            sdn["sha256"],
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
        assert_eq!(entries[10]["details"], Value::Null);
        assert!(entries[10]["text"]
            .as_str()
            .unwrap()
            .ends_with("InternalDefinitionUpdateServer"));
        // Thousandths are read as written, not through a decimal number.
        assert_eq!(
            stamp("2026-12-02T12:13:01.009 x").map(|(time, _)| time % 1000),
            Some(9)
        );
        // A line that continues the one before has no time of its own.
        assert_eq!(entries[11]["timestamp"], Value::Null);
        assert_eq!(entries[11]["line"], 12);
    }

    /// One value as a detection's file holds it.
    fn field(kind: u32, value: &[u8]) -> Vec<u8> {
        let mut out = (value.len() as u32).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(8 + value.len().div_ceil(8) * 8, 0);
        out
    }

    fn text(text: &str) -> Vec<u8> {
        let units: Vec<u8> = text
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        field(0x15, &units)
    }

    fn named(pairs: &[(&str, u32, Vec<u8>)]) -> Vec<u8> {
        let mut bag = vec![1, 0, 0, 0, 0x14, 0, 0, 0];
        bag.extend([0u8; 0x10]);
        for (name, kind, value) in pairs {
            let name: Vec<u8> = name
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            bag.extend((name.len() as u32).to_le_bytes());
            bag.extend(name);
            bag.extend(kind.to_le_bytes());
            if *kind == 6 {
                bag.extend((value.len() as u32).to_le_bytes());
            }
            bag.extend(value);
        }
        field(0x28, &bag)
    }

    fn wide_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const ID: [u8; 16] = [
        0x4D, 0x3C, 0x2B, 0x1A, 0x22, 0x11, 0x44, 0x33, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0xCC,
    ];

    fn detection_file() -> Vec<u8> {
        let mut file = field(0x08, &224_324u64.to_le_bytes());
        file.extend(field(0x1e, &ID));
        file.extend(text("Magic.Version:1.2"));
        file.extend(text("Trojan:Win32/Example"));
        file.extend(field(0x06, &1u32.to_le_bytes()));
        file.extend(field(0x06, &27u32.to_le_bytes()));
        file.extend(text("Magic.Version:1.2"));
        file.extend(text("file"));
        file.extend(text(r"C:\Users\Public\tool.exe"));
        file.extend(field(0x06, &0x4ffu32.to_le_bytes()));
        file.extend(named(&[
            (
                "ThreatTrackingSha256",
                6,
                wide_bytes("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
            ),
            ("ThreatTrackingSigSeq", 4, 77u64.to_le_bytes().to_vec()),
            ("ThreatTrackingStartTime", 4, MARCH.to_le_bytes().to_vec()),
            (
                "ThreatTrackingSha1",
                6,
                wide_bytes("0123456789abcdef0123456789abcdef01234567"),
            ),
            ("ThreatTrackingSize", 4, 85_584u64.to_le_bytes().to_vec()),
            (
                "ThreatTrackingMD5",
                6,
                wide_bytes("0123456789abcdef0123456789abcdef"),
            ),
            ("ThreatTrackingScanFlags", 3, 17u32.to_le_bytes().to_vec()),
            ("ThreatTrackingIsEsuSig", 5, vec![0]),
            ("ThreatTrackingScanType", 3, 0u32.to_le_bytes().to_vec()),
        ]));
        file.extend(field(0x0a, &(MARCH + 600_000_000).to_le_bytes()));
        file.extend(field(0x1e, &[0u8; 16]));
        file.extend(text(r"HOST\ada"));
        file.extend(field(0x06, &3u32.to_le_bytes()));
        file.extend(text(r"C:\Windows\explorer.exe"));
        file.extend(field(0x0a, &MARCH.to_le_bytes()));
        file.extend(field(0x00, &[0u8; 4]));
        file.extend(text(r"HOST\ada"));
        file
    }

    const DETECTION: &str = r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\0C\1A2B3C4D-1122-3344-5566-778899AABBCC";

    #[test]
    fn a_detection_says_what_was_found_on_what_and_for_whom() {
        let mut detection = SourceFile::from_bytes(DETECTION, detection_file());
        detection.created = Some(1_709_251_200_000);
        detection.size = Some(3);
        let other = SourceFile::from_bytes(
            r"C:\ProgramData\Microsoft\Windows Defender\Support\MpWppTracing-1.bin",
            vec![0; 10],
        );
        let entries = DefenderLogs.parse(&[detection, other]).unwrap();
        crate::assert_declared_fields("defender_logs", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let found = &entries[0];
        assert_eq!(found["record"], "detection");
        assert_eq!(found["error"], Value::Null);
        assert_eq!(
            found["detection_id"],
            "1A2B3C4D-1122-3344-5566-778899AABBCC"
        );
        assert_eq!(found["threat"], "Trojan:Win32/Example");
        assert_eq!(found["threat_id"], 224_324);
        assert_eq!(found["resource_type"], "file");
        assert_eq!(found["path"], r"C:\Users\Public\tool.exe");
        assert_eq!(found["sha1"], "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(
            found["sha256"],
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
        assert_eq!(found["md5"], "0123456789abcdef0123456789abcdef");
        assert_eq!(found["file_size"], 85_584);
        assert_eq!(found["detected"], 1_709_251_200_000i64);
        assert_eq!(found["user"], r"HOST\ada");
        assert_eq!(found["process"], r"C:\Windows\explorer.exe");
        assert_eq!(
            found["times"],
            json!([1_709_251_260_000i64, 1_709_251_200_000i64])
        );
        let tracking = &found["resources"][0]["tracking"];
        assert_eq!(tracking["ThreatTrackingSigSeq"], 77);
        assert_eq!(tracking["ThreatTrackingScanFlags"], 17);
        assert_eq!(tracking["ThreatTrackingIsEsuSig"], false);
        assert_eq!(tracking["ThreatTrackingScanType"], 0);
        // Every other value, in the order it stands in.
        assert_eq!(found["values"][0], "Trojan:Win32/Example");
        assert_eq!(found["values"][1], 1);
        assert_eq!(found["values"][2], 27);
        assert_eq!(found["file_created"], 1_709_251_200_000i64);
        assert_eq!(found["size"], 3);
    }

    #[test]
    fn a_detection_file_that_is_damaged_says_so_and_never_panics() {
        let whole = detection_file();
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes(DETECTION, whole[..end].to_vec());
            let entries = DefenderLogs.parse(&[cut]).unwrap();
            crate::assert_declared_fields("defender_logs", &FIELDS, &entries);
            assert_eq!(entries.len(), 1);
        }
        let junk = DefenderLogs
            .parse(&[SourceFile::from_bytes(DETECTION, vec![0xFF; 300])])
            .unwrap();
        assert!(junk[0]["error"].is_string());
        // The file's name still says which detection it was.
        assert_eq!(
            junk[0]["detection_id"],
            "1A2B3C4D-1122-3344-5566-778899AABBCC"
        );
        assert!(named_values(&[1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F]).is_empty());
    }

    #[test]
    fn a_line_that_only_looks_like_a_known_kind_is_kept_as_text() {
        let odd = "2024-03-01T00:00:00.000Z ProcessImageName: cut short\r\n\
DETECTION_ADD\r\n\
2024-13-01T00:00:00.000Z not a date, SDN\r\n\
sha1=0123 too short, sha1:0123456789abcdef0123456789abcdef012345678 too long\r\n";
        // Plain text is read as well as UTF-16, and cut anywhere.
        for end in 0..odd.len() {
            let cut = SourceFile::from_bytes(LOG, odd.as_bytes()[..end].to_vec());
            let entries = DefenderLogs.parse(&[cut]).unwrap();
            crate::assert_declared_fields("defender_logs", &FIELDS, &entries);
        }
        let entries = DefenderLogs
            .parse(&[SourceFile::from_bytes(LOG, odd.as_bytes().to_vec())])
            .unwrap();
        assert_eq!(entries[0]["type"], "estimated impact");
        assert_eq!(entries[0]["details"], Value::Null);
        assert_eq!(entries[1]["type"], "detection add");
        assert_eq!(entries[1]["details"], Value::Null);
        assert_eq!(entries[2]["timestamp"], Value::Null);
        assert_eq!(entries[2]["type"], "sdn");
        assert_eq!(entries[3]["sha1"], Value::Null);
    }
}
