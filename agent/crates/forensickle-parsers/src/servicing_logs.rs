//! Windows' servicing logs: which features and packages were turned on,
//! turned off, added or removed, when, and by what.
//!
//! Turning on a Windows feature is a way to gain something signed by
//! Microsoft and rarely watched: the OpenSSH server, the Subsystem for
//! Linux, Hyper-V, the Telnet and TFTP clients. Removing Defender or
//! another security feature is recorded here as well.
//!
//! The logs give times as the machine's clock showed them, with no time
//! zone. They are reported as written (`time_local`); what the zone was is
//! for the examiner to establish.
//!
//! # `cbs_log`
//!
//! From `CBS.log` and the `CbsPersist_*.log` files it is moved to as it
//! fills, and from the `CbsPersist_*.cab` files Windows later compresses
//! those into, deleting the log: the log is unpacked from the cabinet and
//! read as any other. An entry from one has the cabinet as its `source`
//! and its line in the log inside. Two kinds of entry (`record`):
//!
//!   feature_change   a feature whose state was set
//!   package_change   a change to a package that was reported: an update,
//!                    a language pack, the package behind a feature
//!
//!   source, line         the log and the line, counted from 1
//!   time_local           the line's time, as written
//!   feature              the feature (feature_change)
//!   previous_state, new_state
//!                        its state before and after (feature_change)
//!   remove_payload       true if its files were to be removed too
//!   package              the package
//!   client               what asked: for a feature, the client of the
//!                        last session begun before the line; for a
//!                        package, as the line says
//!   session              that session's identifier (feature_change)
//!   session_result       how that session ended, as written
//!   reboot_required      whether a restart was needed, as written
//!   start_state, target_state, current_state
//!                        the package's states (package_change)
//!   status               the result reported (package_change)
//!   failure_source, release_type, execution_sequence
//!                        as the line gives them (package_change)
//!
//! # `dism_log`
//!
//! From `dism.log`: each command line `dism.exe` was run with, and each
//! call made to the servicing API by any program.
//!
//!   tool                 dism.exe or DISM API
//!   command_line         the command line (dism.exe)
//!   operation            the call made, such as DismEnableFeature (API)
//!   parameters           what it was called with (API)
//!   reads_only           true for a call that changes nothing: opening
//!                        and closing a session, asking what is installed
//!   pid                  the process that made the call (API)
//!   parent_process       for dism.exe, the program that started it; for
//!                        the API, the command line of the process that
//!                        made the call, from the last line before this
//!                        one that says
//!   parent_pid           the starting program's process (dism.exe)

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::wer::text_of;
use crate::{ParseError, Parser, SourceFile};

pub struct CbsLog;
pub struct DismLog;

const CBS_FIELDS: [&str; 20] = [
    "source",
    "record",
    "line",
    "time_local",
    "feature",
    "previous_state",
    "new_state",
    "remove_payload",
    "package",
    "client",
    "session",
    "session_result",
    "reboot_required",
    "start_state",
    "target_state",
    "current_state",
    "status",
    "failure_source",
    "release_type",
    "execution_sequence",
];

const DISM_FIELDS: [&str; 11] = [
    "source",
    "line",
    "time_local",
    "tool",
    "command_line",
    "operation",
    "parameters",
    "reads_only",
    "pid",
    "parent_process",
    "parent_pid",
];

/// A line of either log: its time, the part of Windows that wrote it and
/// what it says. `2024-03-01 09:15:00, Info                  CBS    ...`
fn log_line(line: &str) -> Option<(&str, &str, &str)> {
    let time = line.get(..19)?;
    let shaped = time.bytes().enumerate().all(|(at, b)| match at {
        4 | 7 => b == b'-',
        10 => b == b' ',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return None;
    }
    let rest = line[19..].strip_prefix(", ")?;
    let (level, rest) = rest.split_once(' ')?;
    if level.is_empty()
        || !level
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let rest = rest.trim_start_matches(' ');
    let (component, message) = rest.split_once(' ').unwrap_or((rest, ""));
    (!component.is_empty()).then_some((time, component, message.trim_start_matches(' ')))
}

/// What follows `label` in `text`, up to the next comma. `text` is moved
/// past it, so that labels are found in the order they are asked for.
fn next_field<'a>(text: &mut &'a str, label: &str) -> Option<&'a str> {
    let at = text.find(label)? + label.len();
    let rest = &text[at..];
    let end = rest.find(',').unwrap_or(rest.len());
    *text = &rest[end..];
    let value = rest[..end].trim();
    (!value.is_empty()).then_some(value)
}

/// What follows the last `label` in `text`, up to the next comma.
fn last_field<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let rest = &text[text.rfind(label)? + label.len()..];
    let value = rest[..rest.find(',').unwrap_or(rest.len())].trim();
    (!value.is_empty()).then_some(value)
}

/// The lines of a log, each with its number from 1. The logs are UTF-8;
/// one written as UTF-16 is read as that. A log is hundreds of megabytes
/// on a machine that has been serviced for years, so it is read where it
/// is and its lines are made into text one at a time, as they are asked
/// for. A log compressed into a cabinet is unpacked first, whole.
fn lines_of(source: &SourceFile) -> Result<LinesOf<'_>, ParseError> {
    let mut data = source.whole().map_err(|e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    })?;
    if crate::cabinet::is_cabinet(&data) {
        let (_, log) = crate::cabinet::first_file(&data)
            .map_err(|error| ParseError::Malformed(format!("{}: {error}", source.original_path)))?;
        data = std::borrow::Cow::Owned(log);
    }
    if crate::text::encoding_of(&data).0 != crate::text::Encoding::Utf8 {
        let lines: Vec<(usize, String)> = text_of(&data)
            .lines()
            .enumerate()
            .map(|(at, line)| (at + 1, line.to_string()))
            .collect();
        return Ok(LinesOf::Read(lines.into_iter()));
    }
    let at = if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    Ok(LinesOf::Utf8 {
        data,
        at,
        number: 0,
    })
}

enum LinesOf<'a> {
    /// A log that had to be turned into text whole.
    Read(std::vec::IntoIter<(usize, String)>),
    /// A log in UTF-8: its bytes, where the next line starts, and how
    /// many lines have been passed.
    Utf8 {
        data: std::borrow::Cow<'a, [u8]>,
        at: usize,
        number: usize,
    },
}

impl Iterator for LinesOf<'_> {
    type Item = (usize, String);

    fn next(&mut self) -> Option<(usize, String)> {
        match self {
            LinesOf::Read(lines) => lines.next(),
            LinesOf::Utf8 { data, at, number } => {
                while *at < data.len() {
                    let rest = &data[*at..];
                    let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
                    let line = &rest[..end];
                    *at += end + 1;
                    *number += 1;
                    // Only lines that begin with a year can be entries; the
                    // rest are not worth turning into text.
                    if line.first().is_some_and(u8::is_ascii_digit) {
                        let text = String::from_utf8_lossy(line);
                        return Some((*number, text.trim_end_matches('\r').to_string()));
                    }
                }
                None
            }
        }
    }
}

fn blank(source: &SourceFile, fields: &[&str], line: usize, time: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = fields
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("line".into(), json!(line));
    entry.insert("time_local".into(), json!(time));
    entry
}

/// The file's name, lower-cased.
fn name_of(source: &SourceFile) -> String {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

impl Parser for CbsLog {
    fn artifact_id(&self) -> &'static str {
        "cbs_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CBS_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = name_of(source);
            if !name.starts_with("cbs") || !(name.ends_with(".log") || name.ends_with(".cab")) {
                continue;
            }
            // The session begun last, and how each session ended. A
            // session is looked up within its own log, as its client is.
            let mut session: Option<(String, String)> = None;
            let mut ends: HashMap<String, (String, String)> = HashMap::new();
            let first = entries.len();
            for (number, line) in lines_of(source)? {
                let Some((time, _, message)) = log_line(&line) else {
                    continue;
                };
                if let Some(rest) = message.strip_prefix("Session: ") {
                    if let Some((id, client)) = rest.split_once(" initialized by client ") {
                        let client = client.split(", external").next().unwrap_or(client);
                        session = Some((id.to_string(), client.trim().to_string()));
                    } else if let Some((id, rest)) =
                        rest.split_once(" finalized. Reboot required: ")
                    {
                        let reboot = rest
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or_default();
                        let result = rest
                            .rsplit_once("[HRESULT = ")
                            .and_then(|(_, after)| after.split(']').next());
                        if let Some(result) = result {
                            // The first end written for a session stands.
                            ends.entry(id.to_string())
                                .or_insert((reboot.to_string(), result.to_string()));
                        }
                    }
                    continue;
                }
                if message.contains("Setting Install State") && message.contains("current State") {
                    let mut rest = message;
                    let package = next_field(&mut rest, "Package: ");
                    let feature = next_field(&mut rest, ", Update: ");
                    let previous = next_field(&mut rest, ", current State: ");
                    let new = next_field(&mut rest, ", new state: ");
                    let payload = next_field(&mut rest, ", RemovePayload: ");
                    let mut entry = blank(source, &CBS_FIELDS, number, time);
                    entry.insert("record".into(), json!("feature_change"));
                    entry.insert("package".into(), json!(package));
                    entry.insert("feature".into(), json!(feature));
                    entry.insert("previous_state".into(), json!(previous));
                    entry.insert("new_state".into(), json!(new));
                    entry.insert(
                        "remove_payload".into(),
                        json!(payload.map(|value| value == "1")),
                    );
                    if let Some((id, client)) = &session {
                        entry.insert("session".into(), json!(id));
                        entry.insert("client".into(), json!(client));
                    }
                    entries.push(Value::Object(entry));
                } else if let Some(rest) =
                    message.strip_prefix("Reporting package change for package: ")
                {
                    let whole = rest;
                    let mut rest = rest;
                    let package = {
                        let end = rest.find(',').unwrap_or(rest.len());
                        let package = rest[..end].trim();
                        rest = &rest[end..];
                        (!package.is_empty()).then_some(package)
                    };
                    let current = next_field(&mut rest, ", current: ");
                    let start = next_field(&mut rest, ", start: ");
                    let target = next_field(&mut rest, ", target: ");
                    // The status is the one written just before the
                    // failure's source; a line can name others earlier.
                    let before_failure = whole
                        .find(", failure source: ")
                        .map_or(whole, |at| &whole[..at]);
                    let mut entry = blank(source, &CBS_FIELDS, number, time);
                    entry.insert("record".into(), json!("package_change"));
                    entry.insert("package".into(), json!(package));
                    entry.insert("current_state".into(), json!(current));
                    entry.insert("start_state".into(), json!(start));
                    entry.insert("target_state".into(), json!(target));
                    entry.insert(
                        "status".into(),
                        json!(last_field(before_failure, "status: ")),
                    );
                    entry.insert(
                        "failure_source".into(),
                        json!(last_field(whole, ", failure source: ")),
                    );
                    entry.insert(
                        "reboot_required".into(),
                        json!(last_field(whole, ", reboot required: ")),
                    );
                    entry.insert("client".into(), json!(last_field(whole, ", client id: ")));
                    entry.insert(
                        "execution_sequence".into(),
                        json!(last_field(whole, "execution sequence: ")
                            .and_then(|value| value.parse::<u64>().ok())),
                    );
                    entry.insert(
                        "release_type".into(),
                        json!(last_field(whole, "release type: ")),
                    );
                    entries.push(Value::Object(entry));
                }
            }
            for entry in &mut entries[first..] {
                let Some(end) = entry["session"].as_str().and_then(|id| ends.get(id)) else {
                    continue;
                };
                entry["reboot_required"] = json!(end.0);
                entry["session_result"] = json!(end.1);
            }
        }
        Ok(entries)
    }
}

/// A call to the servicing API that changes nothing: opening and closing
/// a session, asking what is there.
fn reads_only(function: &str) -> bool {
    let Some(name) = function
        .strip_prefix("Dism")
        .and_then(|name| name.strip_suffix("Internal"))
    else {
        return false;
    };
    matches!(
        name,
        "Initialize" | "Shutdown" | "OpenSession" | "CloseSession" | "CheckImageHealth" | "Delete"
    ) || name
        .strip_prefix("Get")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// The process number after `PID=` at the start of an API line.
fn api_pid(message: &str) -> Option<&str> {
    let rest = message.strip_prefix("API: PID=")?;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    (end > 0 && rest[end..].starts_with(' ')).then_some(&rest[..end])
}

impl Parser for DismLog {
    fn artifact_id(&self) -> &'static str {
        "dism_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &DISM_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = name_of(source);
            if !name.ends_with(".log") || !name.starts_with("dism") {
                continue;
            }
            // Who started dism.exe last, and the command line last given
            // for each process that used the API.
            let mut exe_parent: Option<(String, Option<u64>)> = None;
            let mut api_parents: HashMap<String, String> = HashMap::new();
            for (number, line) in lines_of(source)? {
                let Some((time, component, message)) = log_line(&line) else {
                    continue;
                };
                if component != "DISM" {
                    continue;
                }
                if message.starts_with("DISM.EXE: Instance information") {
                    if let Some((_, rest)) = message.split_once("Parent process=") {
                        if let Some((parent, pid)) = rest.rsplit_once(", Parent process PID=") {
                            let digits = pid
                                .find(|c: char| !c.is_ascii_digit())
                                .map_or(pid, |end| &pid[..end]);
                            exe_parent = Some((parent.to_string(), digits.parse().ok()));
                        }
                    }
                } else if let Some((before, parent)) =
                    message.split_once("Parent process command line: ")
                {
                    if let Some(pid) = api_pid(before) {
                        let parent = parent
                            .strip_suffix(" - DismInitializeInternal")
                            .unwrap_or(parent);
                        api_parents.insert(pid.to_string(), parent.to_string());
                    }
                } else if let Some((_, command)) = message.split_once("Executing command line: ") {
                    if !message.starts_with("DISM.EXE: ") {
                        continue;
                    }
                    let mut entry = blank(source, &DISM_FIELDS, number, time);
                    entry.insert("tool".into(), json!("dism.exe"));
                    entry.insert("command_line".into(), json!(command));
                    entry.insert("reads_only".into(), json!(false));
                    if let Some((parent, pid)) = &exe_parent {
                        entry.insert("parent_process".into(), json!(parent));
                        entry.insert("parent_pid".into(), json!(pid));
                    }
                    entries.push(Value::Object(entry));
                } else if let Some((before, rest)) = message.split_once(" Input parameters: ") {
                    // `API: PID=1 TID=2 Input parameters: ... - DismXInternal`
                    let Some(pid) = api_pid(before) else {
                        continue;
                    };
                    let Some((parameters, function)) = rest.rsplit_once(" - ") else {
                        continue;
                    };
                    let named = function.starts_with("Dism")
                        && function.len() > 4
                        && function.bytes().all(|b| b.is_ascii_alphabetic());
                    if !named {
                        continue;
                    }
                    let mut entry = blank(source, &DISM_FIELDS, number, time);
                    entry.insert("tool".into(), json!("DISM API"));
                    entry.insert(
                        "operation".into(),
                        json!(function.strip_suffix("Internal").unwrap_or(function)),
                    );
                    entry.insert("parameters".into(), json!(parameters));
                    entry.insert("reads_only".into(), json!(reads_only(function)));
                    entry.insert("pid".into(), json!(pid.parse::<u64>().ok()));
                    entry.insert("parent_process".into(), json!(api_parents.get(pid)));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CBS: &str = r"C:\Windows\Logs\CBS\CBS.log";
    const DISM: &str = r"C:\Windows\Logs\DISM\dism.log";

    /// Lines are numbered from 1 by where they are in the file, whatever
    /// is between them, and only those that begin with a digit are given:
    /// with either line ending, with or without a mark at the start or a
    /// line ending at the end, and in UTF-16 as well.
    #[test]
    fn lines_are_given_one_at_a_time_with_their_numbers() {
        let text = "2024-03-01 first\r\n  continued\n\n2024-03-02 second\r\nx\n2024-03-03 third";
        let wanted = vec![
            (1, "2024-03-01 first".to_string()),
            (4, "2024-03-02 second".to_string()),
            (6, "2024-03-03 third".to_string()),
        ];
        let read = |bytes: Vec<u8>| -> Vec<(usize, String)> {
            let source = SourceFile::from_bytes("C:/Windows/Logs/CBS/CBS.log", bytes);
            lines_of(&source).unwrap().collect()
        };
        assert_eq!(read(text.as_bytes().to_vec()), wanted);
        assert_eq!(read(format!("{text}\n").into_bytes()), wanted);
        let mut marked = vec![0xEF, 0xBB, 0xBF];
        marked.extend_from_slice(text.as_bytes());
        assert_eq!(read(marked), wanted);
        assert!(read(Vec::new()).is_empty());
        // UTF-16 is turned into text whole, and every line of it is given.
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let lines = read(wide);
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0], wanted[0]);
        assert_eq!(lines[3], wanted[1]);
    }

    #[test]
    fn a_log_line_is_split_into_time_writer_and_message() {
        assert_eq!(
            log_line("2024-03-01 09:15:00, Info                  CBS    Session: 1_2 finalized."),
            Some(("2024-03-01 09:15:00", "CBS", "Session: 1_2 finalized."))
        );
        assert_eq!(
            log_line("    a line carried over from the one before"),
            None
        );
        assert_eq!(log_line("2024-03-01 09:15:00 no comma"), None);
    }

    #[test]
    fn feature_and_package_changes_are_read_from_the_cbs_log() {
        let log = "\
2024-03-01 09:14:58, Info                  CBS    Session: 31091234_1111 initialized by client DISM Package Manager Provider, external staging directory: (null), external registry directory: (null)\r\n\
2024-03-01 09:15:00, Info                  CBS    Exec: Setting Install State for package: x, Package: Microsoft-Windows-TelnetClient-Package~31bf3856ad364e35~amd64~~10.0.22621.1, Update: TelnetClient, current State: Staged, new state: Installed, RemovePayload: 0\r\n\
    a line carried over, which is not an entry\r\n\
2024-03-01 09:15:04, Info                  CBS    Session: 31091234_1111 finalized. Reboot required: no [HRESULT = 0x00000000 - S_OK]\r\n\
2024-03-01 09:15:04, Info                  CBS    Reporting package change for package: Microsoft-Windows-TelnetClient-Package~31bf3856ad364e35~amd64~~10.0.22621.1, current: Installed, pending: Default, start: Staged, applicable: Installed, target: Installed, limit: Installed, hotpatch status: DisabledBecauseNoHotpatchPackage, status: 0x0, failure source: Not Applicable, reboot required: False, client id: DISM Package Manager Provider, initiated offline: False, execution sequence: 412, first merged sequence: 412, reboot reason: REBOOT_NOT_REQUIRED, RM App session: -1, RM App name: N/A, FileName in use: N/A, release type: Feature Pack, OC operation: True, download source: 0\r\n\
2024-03-02 11:00:00, Info                  CBS    Session: 31091300_2222 initialized by client WindowsUpdateAgent, external staging directory: (null)\r\n\
2024-03-02 11:00:03, Info                  CBS    Exec: Setting Install State for package: y, Package: Windows-Defender-Client-Package~31bf3856ad364e35~amd64~~10.0.22621.1, Update: Windows-Defender, current State: Installed, new state: Staged, RemovePayload: 1\r\n";
        let source = SourceFile::from_bytes(CBS, log.as_bytes().to_vec());
        // A file beside it that is not a servicing log is not read.
        let other = SourceFile::from_bytes(r"C:\Windows\Logs\CBS\FilterList.log", b"x".to_vec());
        let entries = CbsLog.parse(&[source, other]).unwrap();
        crate::assert_declared_fields("cbs_log", &CBS_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let telnet = &entries[0];
        assert_eq!(telnet["record"], "feature_change");
        assert_eq!(telnet["line"], 2);
        assert_eq!(telnet["time_local"], "2024-03-01 09:15:00");
        assert_eq!(telnet["feature"], "TelnetClient");
        assert_eq!(
            telnet["package"],
            "Microsoft-Windows-TelnetClient-Package~31bf3856ad364e35~amd64~~10.0.22621.1"
        );
        assert_eq!(telnet["previous_state"], "Staged");
        assert_eq!(telnet["new_state"], "Installed");
        assert_eq!(telnet["remove_payload"], false);
        assert_eq!(telnet["client"], "DISM Package Manager Provider");
        assert_eq!(telnet["session"], "31091234_1111");
        assert_eq!(telnet["session_result"], "0x00000000 - S_OK");
        assert_eq!(telnet["reboot_required"], "no");
        let package = &entries[1];
        assert_eq!(package["record"], "package_change");
        assert_eq!(package["line"], 5);
        assert_eq!(package["current_state"], "Installed");
        assert_eq!(package["start_state"], "Staged");
        assert_eq!(package["target_state"], "Installed");
        assert_eq!(package["status"], "0x0");
        assert_eq!(package["failure_source"], "Not Applicable");
        assert_eq!(package["reboot_required"], "False");
        assert_eq!(package["client"], "DISM Package Manager Provider");
        assert_eq!(package["execution_sequence"], 412);
        assert_eq!(package["release_type"], "Feature Pack");
        // A session that has not ended has no result yet.
        let defender = &entries[2];
        assert_eq!(defender["feature"], "Windows-Defender");
        assert_eq!(defender["new_state"], "Staged");
        assert_eq!(defender["remove_payload"], true);
        assert_eq!(defender["client"], "WindowsUpdateAgent");
        assert_eq!(defender["session_result"], Value::Null);
    }

    /// A log Windows has compressed is read as the log was: the same
    /// entries, with the cabinet as their source and the line in the log.
    #[test]
    fn a_log_compressed_into_a_cabinet_is_read_from_it() {
        const CAB: &str = r"C:\Windows\Logs\CBS\CbsPersist_20240301091500.cab";
        let packed = SourceFile::from_bytes(CAB, crate::cabinet::tests::PACKED.to_vec());
        let entries = CbsLog.parse(&[packed]).unwrap();
        crate::assert_declared_fields("cbs_log", &CBS_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let telnet = &entries[0];
        assert_eq!(telnet["source"], CAB);
        assert_eq!(telnet["line"], 450);
        assert_eq!(telnet["time_local"], "2024-03-01 09:07:30");
        assert_eq!(telnet["feature"], "TelnetClient");
        assert_eq!(telnet["new_state"], "Installed");
        assert_eq!(telnet["client"], "DISM Package Manager Provider");
        assert_eq!(telnet["session"], "31091234_1111");
        assert_eq!(telnet["session_result"], "0x00000000 - S_OK");

        // The same from a cabinet that holds the log as it is.
        let (_, log) = crate::cabinet::first_file(crate::cabinet::tests::PACKED).unwrap();
        let stored = crate::cabinet::tests::stored("CbsPersist_20240301091500.log", &log);
        let again = CbsLog
            .parse(&[SourceFile::from_bytes(CAB, stored)])
            .unwrap();
        assert_eq!(again, entries);

        // A cabinet that cannot be unpacked is an error that names it, not
        // a log with nothing in it.
        let cut = &crate::cabinet::tests::PACKED[..9_000];
        let error = CbsLog
            .parse(&[SourceFile::from_bytes(CAB, cut.to_vec())])
            .unwrap_err();
        assert!(error.to_string().contains("CbsPersist_20240301091500.cab"));
    }

    /// The servicing logs of a real machine, cabinets and all: how many
    /// entries each gives. `FS_CBS` is the folder they are in.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_CBS") else {
            return;
        };
        for file in std::fs::read_dir(folder).unwrap().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            let source = SourceFile::new(name.clone(), file.path());
            let started = std::time::Instant::now();
            match CbsLog.parse(&[source]) {
                Ok(entries) => {
                    println!("{name}: {} entries, {:?}", entries.len(), started.elapsed())
                }
                Err(error) => println!("{name}: {error}"),
            }
        }
    }

    #[test]
    fn dism_commands_and_api_calls_are_read_with_who_made_them() {
        let log = "\
2024-03-01 09:14:50, Info                  DISM   DISM.EXE: Instance information: Host machine information: OS Version=10.0.22621, Running architecture=amd64, Number of processors=8, Parent process=C:\\Windows\\System32\\cmd.exe, Parent process PID=4321\r\n\
2024-03-01 09:14:50, Info                  DISM   DISM.EXE: Executing command line: dism  /online /enable-feature /featurename:TelnetClient\r\n\
2024-03-01 09:14:51, Info                  DISM   DISM Provider Store: PID=900 TID=901 Connecting to the provider located at C:\\x. - CDISMProviderStore::Internal_LoadProvider\r\n\
2024-03-01 10:00:00, Info                  DISM   API: PID=7000 TID=7001 DismApi.dll: Parent process command line: powershell.exe -nop -w hidden - DismInitializeInternal\r\n\
2024-03-01 10:00:00, Info                  DISM   API: PID=7000 TID=7001 Input parameters: LogLevel: 2, LogFilePath: (null), ScratchDirectory: (null) - DismInitializeInternal\r\n\
2024-03-01 10:00:02, Info                  DISM   API: PID=7000 TID=7001 Input parameters: Session: 2, FeatureName: Microsoft-Windows-Subsystem-Linux, Identifier: (null), All: 0 - DismEnableFeatureInternal\r\n\
2024-03-01 10:00:03, Info                  DISM   API: PID=7000 TID=7001 Input parameters: Session: 2 - DismGetFeaturesInternal\r\n\
2024-03-01 10:00:04, Info                  CSI    not a servicing line\r\n";
        let source = SourceFile::from_bytes(DISM, log.as_bytes().to_vec());
        let entries = DismLog.parse(&[source]).unwrap();
        crate::assert_declared_fields("dism_log", &DISM_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let command = &entries[0];
        assert_eq!(command["tool"], "dism.exe");
        assert_eq!(command["line"], 2);
        assert_eq!(
            command["command_line"],
            "dism  /online /enable-feature /featurename:TelnetClient"
        );
        assert_eq!(command["parent_process"], r"C:\Windows\System32\cmd.exe");
        assert_eq!(command["parent_pid"], 4321);
        assert_eq!(command["pid"], Value::Null);
        let opened = &entries[1];
        assert_eq!(opened["operation"], "DismInitialize");
        assert_eq!(opened["reads_only"], true);
        let enabled = &entries[2];
        assert_eq!(enabled["tool"], "DISM API");
        assert_eq!(enabled["operation"], "DismEnableFeature");
        assert_eq!(
            enabled["parameters"],
            "Session: 2, FeatureName: Microsoft-Windows-Subsystem-Linux, Identifier: (null), All: 0"
        );
        assert_eq!(enabled["reads_only"], false);
        assert_eq!(enabled["pid"], 7000);
        assert_eq!(enabled["parent_process"], "powershell.exe -nop -w hidden");
        assert_eq!(enabled["time_local"], "2024-03-01 10:00:02");
        assert_eq!(entries[3]["operation"], "DismGetFeatures");
        assert_eq!(entries[3]["reads_only"], true);
    }

    #[test]
    fn a_log_written_as_utf16_is_read_too() {
        let line = "2024-03-01 09:14:50, Info                  DISM   DISM.EXE: Executing command line: dism /online /get-features\r\n";
        let mut data = vec![0xFF, 0xFE];
        data.extend(line.encode_utf16().flat_map(u16::to_le_bytes));
        let entries = DismLog
            .parse(&[SourceFile::from_bytes(DISM, data)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["command_line"], "dism /online /get-features");
    }
}
