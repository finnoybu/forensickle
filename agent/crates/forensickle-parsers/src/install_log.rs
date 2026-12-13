//! The install log: what was installed on a Mac, and when.
//!
//! `/var/log/install.log` is written by the installer, the software
//! update service and the programs that work for them. It is the one
//! account macOS keeps in plain text of every package installed: which
//! package was opened and from where, the scripts it ran, the bundles it
//! put in place, and whether it ended well. It goes back to the day the
//! machine was set up unless it was turned over; older parts are kept
//! beside it, compressed, as `install.log.0.gz` and so on.
//!
//! A line is `2024-03-01 09:30:00-05 host process[123]: message`, the
//! time being local with the hours it is from UTC after it. Lines
//! written while the machine was first set up are in an older form,
//! `Mar  1 09:30:00 host process[123]: message`, which gives no year and
//! no zone, so `time` is empty for them and `time_text` has what was
//! written. A line that begins otherwise is more of the message before.
//!
//! One entry for each message. Entry fields:
//!   path                the log file
//!   line                the line the message begins on, counted from 1
//!   time                when it was written, UTC epoch milliseconds
//!   time_text           the time as written
//!   host                the machine's name as it was then
//!   process, pid        the program that wrote it
//!   message             what it wrote, several lines where it had them
//!   event               for a message that marks a step of an install:
//!                       `opened_from` (the package the user opened, in
//!                       `subject`), `package_opened`, `install_begin`,
//!                       `package_extracted`, `script` (its name in
//!                       `subject`), `installed` (the package's name in
//!                       `subject`, its version in `version`),
//!                       `bundle_touched`, `bundle_registered`,
//!                       `install_end`, `install_succeeded`,
//!                       `install_failed`
//!   subject, version    what the step was about
//!   error               why a file could not be read

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{ParseError, Parser, SourceFile};

pub struct InstallLog;

const FIELDS: [&str; 12] = [
    "path",
    "line",
    "time",
    "time_text",
    "host",
    "process",
    "pid",
    "message",
    "event",
    "subject",
    "version",
    "error",
];

/// Days from 1970 to a date.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn number(text: &str) -> Option<i64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `2024-03-01 09:30:00-05` at the start of a line: its time, and how
/// many bytes it took.
fn stamp(line: &str) -> Option<(i64, usize)> {
    let head = line.get(..22)?.as_bytes();
    let marks = [(4, b'-'), (7, b'-'), (10, b' '), (13, b':'), (16, b':')];
    if marks.iter().any(|(at, mark)| head[*at] != *mark) || !matches!(head[19], b'+' | b'-') {
        return None;
    }
    let part = |from: usize, to: usize| number(&line[from..to]);
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    let mut offset = part(20, 22)? * 3600;
    let mut length = 22;
    // `-0530`, where the zone is not a whole number of hours.
    if let Some(minutes) = line.get(22..24).and_then(number) {
        offset += minutes * 60;
        length = 24;
    }
    if head[19] == b'-' {
        offset = -offset;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let local = days(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some(((local - offset) * 1000, length))
}

/// `Mar  1 09:30:00` at the start of a line: how many bytes it took.
fn old_stamp(line: &str) -> Option<usize> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let head = line.get(..15)?.as_bytes();
    let shaped = MONTHS.contains(&&line[..3])
        && head[3] == b' '
        && head[6] == b' '
        && head[9] == b':'
        && head[12] == b':'
        && number(line[4..6].trim_start()).is_some()
        && [(7, 9), (10, 12), (13, 15)]
            .iter()
            .all(|(from, to)| number(&line[*from..*to]).is_some());
    shaped.then_some(15)
}

/// ` host process[123]: message` after a time.
fn rest(text: &str) -> Option<(&str, &str, i64, &str)> {
    let text = text.strip_prefix(' ')?;
    let (host, text) = text.split_once(' ')?;
    let (head, message) = text
        .split_once("]: ")
        .or_else(|| text.strip_suffix("]:").map(|head| (head, "")))?;
    let (process, pid) = head.rsplit_once('[')?;
    Some((host, process, number(pid)?, message))
}

/// The step of an install a message marks, with what it is about.
fn event(message: &str) -> Option<(&'static str, Option<&str>, Option<&str>)> {
    let until = |text: &'static str, end: &str| -> Option<&str> {
        let after = message.strip_prefix(text)?;
        Some(after.split_once(end).map_or(after, |(subject, _)| subject))
    };
    if message == "PackageKit: ----- Begin install -----" {
        return Some(("install_begin", None, None));
    }
    if message == "PackageKit: ----- End install -----" {
        return Some(("install_end", None, None));
    }
    if let Some(after) = message.strip_prefix("Installed \"") {
        let (name, after) = after.split_once("\" (")?;
        let version = after
            .strip_suffix(')')
            .filter(|version| !version.is_empty());
        return Some(("installed", Some(name), version));
    }
    if let Some(after) = message.strip_prefix("PackageKit: Executing script \"") {
        return Some(("script", after.split_once('"').map(|(name, _)| name), None));
    }
    if message.starts_with("PackageKit: Install Failed")
        || message == "Displaying 'Install Failed' UI."
    {
        return Some(("install_failed", None, None));
    }
    if message == "Displaying 'Install Succeeded' UI." {
        return Some(("install_succeeded", None, None));
    }
    let steps: [(&str, &str, &str); 5] = [
        ("opened_from", "Opened from: ", "\n"),
        ("package_opened", "Product archive ", " trustLevel="),
        (
            "package_extracted",
            "PackageKit: Extracting ",
            " (destination=",
        ),
        ("bundle_touched", "PackageKit: Touched bundle ", "\n"),
        (
            "bundle_registered",
            "PackageKit: Registered bundle ",
            " for uid ",
        ),
    ];
    steps
        .into_iter()
        .find_map(|(name, text, end)| until(text, end).map(|subject| (name, Some(subject), None)))
}

fn blank(path: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("path".into(), json!(path));
    entry
}

/// Puts the message gathered so far, and what it marks, in its entry.
fn close(entries: &mut Vec<Value>, open: Option<(Map<String, Value>, String)>) {
    let Some((mut entry, message)) = open else {
        return;
    };
    if let Some((name, subject, version)) = event(&message) {
        entry.insert("event".into(), json!(name));
        entry.insert("subject".into(), json!(subject));
        entry.insert("version".into(), json!(version));
    }
    entry.insert("message".into(), json!(message));
    entries.push(Value::Object(entry));
}

impl Parser for InstallLog {
    fn artifact_id(&self) -> &'static str {
        "install_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: path.to_string(),
                source: error,
            })?;
            let mut plain = Vec::new();
            let problem = if bytes.starts_with(&[0x1f, 0x8b]) {
                flate2::read::MultiGzDecoder::new(&bytes[..])
                    .read_to_end(&mut plain)
                    .err()
                    .map(|error| format!("its gzip compression could not be undone: {error}"))
            } else if bytes.starts_with(b"BZh") {
                Some("compressed with bzip2, which is not read".to_string())
            } else {
                plain.extend_from_slice(&bytes);
                None
            };

            let text = String::from_utf8_lossy(&plain);
            let mut open: Option<(Map<String, Value>, String)> = None;
            for (index, line) in text.lines().enumerate() {
                let dated = stamp(line)
                    .map(|(time, length)| (Some(time), length))
                    .or_else(|| old_stamp(line).map(|length| (None, length)));
                let parts = dated.and_then(|(time, length)| {
                    rest(&line[length..]).map(|parts| (time, length, parts))
                });
                let Some((time, length, (host, process, pid, message))) = parts else {
                    // More of the message before; or, at the head of a
                    // file, a line with nothing before it.
                    match open.as_mut() {
                        Some((_, message)) => {
                            message.push('\n');
                            message.push_str(line);
                        }
                        None if !line.trim().is_empty() => {
                            let mut entry = blank(path);
                            entry.insert("line".into(), json!(index + 1));
                            open = Some((entry, line.to_string()));
                        }
                        None => {}
                    }
                    continue;
                };
                close(&mut entries, open.take());
                let mut entry = blank(path);
                entry.insert("line".into(), json!(index + 1));
                entry.insert("time".into(), json!(time));
                entry.insert("time_text".into(), json!(&line[..length]));
                entry.insert("host".into(), json!(host));
                entry.insert("process".into(), json!(process));
                entry.insert("pid".into(), json!(pid));
                open = Some((entry, message.to_string()));
            }
            close(&mut entries, open.take());

            if let Some(problem) = problem {
                let mut entry = blank(path);
                entry.insert("error".into(), json!(problem));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const LOG: &str = "\
Mar  1 08:00:00 localhost opendirectoryd[70]: starting
2024-03-01 09:30:00-05 adas-mac Installer[410]: Opened from: /Users/ada/Downloads/Notes-4.2.pkg
2024-03-01 09:30:01-05 adas-mac installer[411]: Product archive /Users/ada/Downloads/Notes-4.2.pkg trustLevel=350
2024-03-01 09:30:02-05 adas-mac installd[412]: PackageKit: ----- Begin install -----
2024-03-01 09:30:03-05 adas-mac installd[412]: PackageKit: Extracting file:///Users/ada/Downloads/Notes-4.2.pkg#notes.pkg (destination=/tmp/sandbox, uid=0)
2024-03-01 09:30:04-05 adas-mac package_script_service[413]: PackageKit: Executing script \"postinstall\" in /tmp/sandbox/Scripts
2024-03-01 09:30:05-05 adas-mac installd[412]: Installed \"Notes\" (4.2)
2024-03-01 09:30:06-05 adas-mac installd[412]: PackageKit: Touched bundle /Applications/Notes.app
2024-03-01 09:30:07-05 adas-mac installd[412]: PackageKit: ----- End install -----
2024-03-01 09:30:08-05 adas-mac Language Chooser[9]: Set of things:
\t(
\t    one
\t)
2024-03-01 20:00:00+0530 adas-mac Installer[410]: Displaying 'Install Succeeded' UI.
";

    #[test]
    fn each_message_is_an_entry_and_the_steps_of_an_install_are_named() {
        let entries = InstallLog
            .parse(&[SourceFile::from_bytes(
                "/var/log/install.log",
                LOG.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("install_log", InstallLog.fields(), &entries);
        assert_eq!(entries.len(), 11);

        // The older form gives no year, so no time.
        assert_eq!(entries[0]["time"], Value::Null);
        assert_eq!(entries[0]["time_text"], "Mar  1 08:00:00");
        assert_eq!(entries[0]["process"], "opendirectoryd");
        assert_eq!(entries[0]["message"], "starting");

        // 09:30 five hours behind UTC is 14:30 UTC.
        assert_eq!(entries[1]["time"], 1_709_303_400_000i64);
        assert_eq!(entries[1]["host"], "adas-mac");
        assert_eq!(entries[1]["pid"], 410);
        assert_eq!(entries[1]["line"], 2);
        assert_eq!(entries[1]["event"], "opened_from");
        assert_eq!(entries[1]["subject"], "/Users/ada/Downloads/Notes-4.2.pkg");
        assert_eq!(entries[2]["event"], "package_opened");
        assert_eq!(entries[2]["subject"], "/Users/ada/Downloads/Notes-4.2.pkg");
        assert_eq!(entries[3]["event"], "install_begin");
        assert_eq!(entries[4]["event"], "package_extracted");
        assert_eq!(
            entries[4]["subject"],
            "file:///Users/ada/Downloads/Notes-4.2.pkg#notes.pkg"
        );
        assert_eq!(entries[5]["event"], "script");
        assert_eq!(entries[5]["subject"], "postinstall");
        assert_eq!(entries[6]["event"], "installed");
        assert_eq!(entries[6]["subject"], "Notes");
        assert_eq!(entries[6]["version"], "4.2");
        assert_eq!(entries[7]["event"], "bundle_touched");
        assert_eq!(entries[7]["subject"], "/Applications/Notes.app");
        assert_eq!(entries[8]["event"], "install_end");

        // A program's name may have a space, and a message more lines.
        assert_eq!(entries[9]["process"], "Language Chooser");
        assert_eq!(entries[9]["message"], "Set of things:\n\t(\n\t    one\n\t)");
        assert_eq!(entries[9]["event"], Value::Null);

        // 20:00 five and a half hours ahead of UTC is 14:30 UTC.
        assert_eq!(entries[10]["time"], 1_709_303_400_000i64);
        assert_eq!(entries[10]["event"], "install_succeeded");
        assert_eq!(entries[10]["line"], 14);
    }

    #[test]
    fn an_older_part_is_read_through_its_compression_and_what_cannot_be_is_said() {
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(LOG.as_bytes()).unwrap();
        let packed = packed.finish().unwrap();
        let entries = InstallLog
            .parse(&[
                SourceFile::from_bytes("/var/log/install.log.0.gz", packed.clone()),
                SourceFile::from_bytes("/var/log/install.log.1.bz2", b"BZh91AY".to_vec()),
                SourceFile::from_bytes("/var/log/install.log.2.gz", packed[..40].to_vec()),
                SourceFile::from_bytes("/var/log/install.log.3", b"\n".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("install_log", InstallLog.fields(), &entries);
        assert_eq!(entries[6]["path"], "/var/log/install.log.0.gz");
        assert_eq!(entries[6]["subject"], "Notes");
        let errors: Vec<&Value> = entries.iter().filter(|e| e["error"].is_string()).collect();
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0]["path"], "/var/log/install.log.1.bz2");
        assert_eq!(errors[1]["path"], "/var/log/install.log.2.gz");
    }
}
