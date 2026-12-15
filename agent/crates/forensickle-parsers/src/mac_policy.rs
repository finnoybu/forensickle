//! What a Mac was let run and what failed while running: the state of
//! its malware definitions, and the reports macOS writes when a program
//! crashes, hangs or is stopped.
//!
//! `xprotect`: what XProtect has to go by, from its bundle. One entry
//! for each thing a file names, told apart by `kind`:
//! - `bundle_version`: the bundle's own version (`version`, `build`),
//!   with its identifier in `item`.
//! - `definitions_version`: the number of the definitions (`version`).
//! - `signature`: a family of malware XProtect knows, with its name in
//!   `item`, the kind of file it is looked for in (`detail`) and how
//!   many patterns it has (`matches`).
//! - `yara_rule`: a rule of the newer list, by name.
//! - `blocked_extension`: a Safari extension that is refused, with its
//!   developer in `detail`.
//! - `plugin_minimum`: a browser plug-in and the least version let run.
//! - `java_minimum`: the least version of Java let run in a browser.
//! - `gatekeeper_check`: a signing identifier Gatekeeper is told to look
//!   at again.
//!
//! `crash_reports`: one entry for each report, whatever its form.
//! - `report_type`: `crash`, `hang`, `jetsam` (memory ran out),
//!   `diagnostic` (a program used too much of something), `panic`, or
//!   `other`; `bug_type` is the number macOS gave the report.
//! - `time`: when it happened; `launched`: when the program started.
//! - `incident_id`, `os_version`.
//! - `process_name`, `process_path`, `bundle_id`, `app_version`,
//!   `build_version`, `pid`, `user_id`.
//! - `parent_process`, `parent_pid`, `responsible_process`,
//!   `responsible_pid`: who started it and whom macOS holds to answer
//!   for it.
//! - `exception_type`, `exception_signal`, `exception_codes`,
//!   `termination`: why it ended; `crashed_thread`: the number of the
//!   thread it ended in.
//! - `signing_id`, `team_id`, `cpu_type`, `translated`.
//! - `event`, `action_taken`: of a diagnostic report, what was used too
//!   much and what macOS did about it.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name, text_of};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

const XPROTECT_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "kind",
    "item",
    "detail",
    "version",
    "build",
    "matches",
    "error",
];

pub struct Xprotect;

impl Parser for Xprotect {
    fn artifact_id(&self) -> &'static str {
        "xprotect"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        XPROTECT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut add = |kind: &str, set: &[(&str, Value)]| {
                let mut entry = begin(source, XPROTECT_FIELDS);
                entry.insert("kind".into(), json!(kind));
                for (name, value) in set {
                    entry.insert((*name).into(), value.clone());
                }
                entries.push(Value::Object(entry));
            };
            let name = file_name(&source.original_path);
            if name.ends_with(".yara") || name.ends_with(".yr") {
                for rule in yara_rules(&text_of(source)?) {
                    add("yara_rule", &[("item", json!(rule))]);
                }
                continue;
            }
            let read = match plist::read(&bytes_of(source)?) {
                Ok(read) => read,
                Err(why) => {
                    entries.push(failed(source, XPROTECT_FIELDS, why.to_string()));
                    continue;
                }
            };
            let text = |value: Option<&Plist>| json!(value.and_then(Plist::text));
            match name {
                "Info.plist" => add(
                    "bundle_version",
                    &[
                        ("item", text(read.get("CFBundleIdentifier"))),
                        ("version", text(read.get("CFBundleShortVersionString"))),
                        ("build", text(read.get("CFBundleVersion"))),
                    ],
                ),
                "XProtect.meta.plist" => {
                    add(
                        "definitions_version",
                        &[("version", number(read.get("Version")))],
                    );
                    if let Some(least) = read.get("JavaWebComponentVersionMinimum") {
                        add(
                            "java_minimum",
                            &[("item", json!("java")), ("version", text(Some(least)))],
                        );
                    }
                    let blocked = read.get("ExtensionBlacklist");
                    for one in blocked
                        .and_then(|b| b.get("Extensions"))
                        .map(Plist::list)
                        .unwrap_or_default()
                    {
                        add(
                            "blocked_extension",
                            &[
                                ("item", text(one.get("CFBundleIdentifier"))),
                                ("detail", text(one.get("Developer Identifier"))),
                            ],
                        );
                    }
                    for (_, plugins) in read
                        .get("PlugInBlacklist")
                        .map(Plist::pairs)
                        .unwrap_or_default()
                    {
                        for (plugin, rule) in plugins.pairs() {
                            add(
                                "plugin_minimum",
                                &[
                                    ("item", json!(plugin)),
                                    ("version", text(rule.get("MinimumPlugInBundleVersion"))),
                                ],
                            );
                        }
                    }
                    let checks = read.get("GKChecks").and_then(|c| c.get("CodeSignatureIDs"));
                    for one in checks.map(Plist::texts).unwrap_or_default() {
                        add("gatekeeper_check", &[("item", json!(one))]);
                    }
                }
                _ => {
                    for one in read.list() {
                        let kind = one
                            .get("LaunchServices")
                            .and_then(|l| l.get("LSItemContentType"));
                        add(
                            "signature",
                            &[
                                ("item", text(one.get("Description"))),
                                ("detail", text(kind)),
                                ("matches", json!(one.get("Matches").map(|m| m.list().len()))),
                            ],
                        );
                    }
                }
            }
        }
        Ok(entries)
    }
}

/// A number as text, without a fraction it does not have.
fn number(value: Option<&Plist>) -> Value {
    match value {
        Some(Plist::Real(real)) if real.fract() == 0.0 => json!(format!("{real:.0}")),
        Some(Plist::Real(real)) => json!(real.to_string()),
        Some(Plist::Integer(whole)) => json!(whole.to_string()),
        Some(other) => json!(other.text()),
        None => Value::Null,
    }
}

/// The names of the rules of a YARA file.
fn yara_rules(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let mut word = words.next()?;
            while word == "private" || word == "global" {
                word = words.next()?;
            }
            (word == "rule").then(|| words.next())?
        })
        .map(|name| name.trim_end_matches(['{', ':']))
        .filter(|name| !name.is_empty())
        .collect()
}

const CRASH_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "report_type",
    "bug_type",
    "time",
    "launched",
    "incident_id",
    "os_version",
    "process_name",
    "process_path",
    "bundle_id",
    "app_version",
    "build_version",
    "pid",
    "user_id",
    "parent_process",
    "parent_pid",
    "responsible_process",
    "responsible_pid",
    "exception_type",
    "exception_signal",
    "exception_codes",
    "crashed_thread",
    "termination",
    "signing_id",
    "team_id",
    "cpu_type",
    "translated",
    "event",
    "action_taken",
    "error",
];

pub struct CrashReports;

impl Parser for CrashReports {
    fn artifact_id(&self) -> &'static str {
        "crash_reports"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        CRASH_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            let mut entry = begin(source, CRASH_FIELDS);
            let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
            let known = match serde_json::from_str::<Value>(first) {
                Ok(head) if head.is_object() => {
                    let body = serde_json::from_str::<Value>(rest).unwrap_or(Value::Null);
                    structured(&head, &body, &mut entry);
                    if body.is_null() {
                        worded(rest, &mut entry);
                    }
                    true
                }
                _ => worded(&text, &mut entry),
            };
            if !known {
                entries.push(failed(source, CRASH_FIELDS, "not a report macOS writes"));
                continue;
            }
            if entry["report_type"].is_null() {
                let kind = type_of(entry["bug_type"].as_str(), &source.original_path);
                entry.insert("report_type".into(), json!(kind));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

/// What kind of report this is, from the number macOS gave it or, for
/// want of one, from its file's name.
fn type_of(bug_type: Option<&str>, path: &str) -> &'static str {
    let ending = path.rsplit('.').next().unwrap_or_default();
    match (bug_type.unwrap_or_default(), ending) {
        ("109" | "309" | "385", _) | ("", "crash") => "crash",
        ("298", _) => "jetsam",
        ("210", _) | ("", "panic") => "panic",
        ("288" | "388", _) | ("", "hang" | "spin") => "hang",
        ("142" | "145" | "202" | "206" | "211" | "313", _) | ("", "diag") => "diagnostic",
        _ => "other",
    }
}

/// A report in the form macOS has written since version 12: a line that
/// says what the report is, and the report itself.
fn structured(head: &Value, body: &Value, entry: &mut Map<String, Value>) {
    let text = |value: &Value| match value {
        Value::String(text) => json!(text),
        Value::Number(number) => json!(number.to_string()),
        _ => Value::Null,
    };
    let first = |values: &[&Value]| {
        values
            .iter()
            .find(|v| !v.is_null())
            .map_or(Value::Null, |v| (*v).clone())
    };
    let mut set = |name: &str, value: Value| {
        if !value.is_null() {
            entry.insert(name.into(), value);
        }
    };
    set(
        "bug_type",
        text(&first(&[&head["bug_type"], &body["bug_type"]])),
    );
    let when = first(&[&body["captureTime"], &head["timestamp"], &body["date"]]);
    set("time", json!(when.as_str().and_then(report_time)));
    set(
        "launched",
        json!(body["procLaunch"].as_str().and_then(report_time)),
    );
    set(
        "incident_id",
        first(&[&head["incident_id"], &body["incident"]]),
    );
    set(
        "os_version",
        first(&[&head["os_version"], &body["osVersion"]["train"]]),
    );
    set(
        "process_name",
        first(&[
            &body["procName"],
            &head["name"],
            &head["app_name"],
            &body["largestProcess"],
        ]),
    );
    set("process_path", body["procPath"].clone());
    set(
        "bundle_id",
        first(&[&body["bundleInfo"]["CFBundleIdentifier"], &head["bundleID"]]),
    );
    set("app_version", text(&head["app_version"]));
    set("build_version", text(&head["build_version"]));
    set("pid", body["pid"].clone());
    set("user_id", text(&body["userID"]));
    set("parent_process", body["parentProc"].clone());
    set("parent_pid", body["parentPid"].clone());
    set("responsible_process", body["responsibleProc"].clone());
    set("responsible_pid", body["responsiblePid"].clone());
    set("exception_type", body["exception"]["type"].clone());
    set("exception_signal", body["exception"]["signal"].clone());
    set("exception_codes", body["exception"]["codes"].clone());
    set("crashed_thread", body["faultingThread"].clone());
    let ended = &body["termination"];
    if ended.is_object() {
        let said = ended["indicator"].as_str().unwrap_or_default();
        let space = ended["namespace"].as_str().unwrap_or_default();
        let by = ended["byProc"]
            .as_str()
            .map(|by| format!(", by {by}"))
            .unwrap_or_default();
        set("termination", json!(format!("{space}: {said}{by}")));
    }
    set("signing_id", body["codeSigningID"].clone());
    set("team_id", body["codeSigningTeamID"].clone());
    set("cpu_type", body["cpuType"].clone());
    set("translated", body["translated"].clone());
}

/// A report in words: lines of a name, a colon and a value, until the
/// first that is not. Says whether there was any such line macOS writes.
fn worded(text: &str, entry: &mut Map<String, Value>) -> bool {
    let mut known = false;
    for line in text.lines().take(120) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || name.starts_with(' ') {
            continue;
        }
        // `name [123]`, as a process and its parent are given.
        let numbered = || {
            let (name, id) = value.rsplit_once(" [")?;
            Some((name.trim(), id.trim_end_matches(']').parse::<i64>().ok()?))
        };
        let mut set = |name: &str, value: Value| {
            if entry.get(name).is_none_or(Value::is_null) {
                entry.insert(name.into(), value);
            }
        };
        match name {
            "Date/Time" => set("time", json!(report_time(value))),
            "Launch Time" => set("launched", json!(report_time(value))),
            "Incident Identifier" => set("incident_id", json!(value)),
            "OS Version" => set("os_version", json!(value)),
            "Command" => set("process_name", json!(value)),
            "Process" => match numbered() {
                Some((process, pid)) => {
                    set("process_name", json!(process));
                    set("pid", json!(pid));
                }
                None => set("process_name", json!(value)),
            },
            "Path" => set("process_path", json!(value)),
            "Identifier" => set("bundle_id", json!(value)),
            "Version" => set("app_version", json!(value)),
            "PID" => set("pid", json!(value.parse::<i64>().ok())),
            "User ID" => set("user_id", json!(value)),
            "Parent" | "Parent Process" => match numbered() {
                Some((process, pid)) => {
                    set("parent_process", json!(process));
                    set("parent_pid", json!(pid));
                }
                None => set("parent_process", json!(value)),
            },
            "Responsible" => match numbered() {
                Some((process, pid)) => {
                    set("responsible_process", json!(process));
                    set("responsible_pid", json!(pid));
                }
                None => set("responsible_process", json!(value)),
            },
            "Exception Type" => set("exception_type", json!(value)),
            "Exception Codes" => set("exception_codes", json!(value)),
            "Crashed Thread" => set(
                "crashed_thread",
                json!(value
                    .split_whitespace()
                    .next()
                    .and_then(|number| number.parse::<i64>().ok())),
            ),
            "Termination Reason" => set("termination", json!(value)),
            "Team ID" => set("team_id", json!(value)),
            "Code Type" => set("cpu_type", json!(value)),
            "Event" => set("event", json!(value)),
            "Action taken" => set("action_taken", json!(value)),
            _ => continue,
        }
        known = true;
    }
    known
}

/// `2024-03-01 10:00:00.250 -0500`, with or without the fraction and
/// the distance from UTC, as UTC epoch milliseconds.
fn report_time(text: &str) -> Option<i64> {
    let mut words = text.split_whitespace();
    let (date, clock) = (words.next()?, words.next()?);
    let mut date = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let (clock, fraction) = clock.split_once('.').unwrap_or((clock, ""));
    let mut clock = clock.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || fraction.len() > 9 {
        return None;
    }
    let digits: String = fraction.chars().chain("000".chars()).take(3).collect();
    let fraction = digits.parse::<i64>().ok()?;
    let offset = match words.next() {
        Some(zone) if zone.len() == 5 => {
            let sign = if zone.starts_with('-') { -1 } else { 1 };
            let hours = zone.get(1..3)?.parse::<i64>().ok()?;
            let minutes = zone.get(3..5)?.parse::<i64>().ok()?;
            sign * (hours * 60 + minutes)
        }
        _ => 0,
    };
    // Days since 1970-01-01, by Howard Hinnant's count of days.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute - offset) * 60 + second) * 1000 + fraction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    const MARCH_MS: i64 = 1_709_251_200_000;

    #[test]
    fn a_reports_time_is_read_with_its_distance_from_utc() {
        assert_eq!(
            report_time("2024-03-01 00:00:00.250 +0000"),
            Some(MARCH_MS + 250)
        );
        assert_eq!(report_time("2024-02-29 19:00:00.00 -0500"), Some(MARCH_MS));
        assert_eq!(
            report_time("2024-03-01 05:30:00.1234 +0530"),
            Some(MARCH_MS + 123)
        );
        assert_eq!(report_time("2024-03-01 00:00:01"), Some(MARCH_MS + 1000));
        assert_eq!(report_time("yesterday at noon"), None);
    }

    #[test]
    fn each_thing_xprotect_goes_by_is_an_entry_of_its_kind() {
        let bundle = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents";
        let info = binary(&dict(&[
            ("CFBundleIdentifier", text("com.apple.XProtect")),
            ("CFBundleShortVersionString", text("5300")),
            ("CFBundleVersion", text("1")),
        ]));
        let meta = binary(&dict(&[
            ("Version", Plist::Real(5300.0)),
            (
                "ExtensionBlacklist",
                dict(&[(
                    "Extensions",
                    Plist::List(vec![dict(&[
                        ("CFBundleIdentifier", text("com.example.badext")),
                        ("Developer Identifier", text("ABCDE12345")),
                    ])]),
                )]),
            ),
            ("JavaWebComponentVersionMinimum", text("1.6.0_45")),
            (
                "PlugInBlacklist",
                dict(&[(
                    "10",
                    dict(&[(
                        "com.example.plugin",
                        dict(&[("MinimumPlugInBundleVersion", text("11.2"))]),
                    )]),
                )]),
            ),
            (
                "GKChecks",
                dict(&[("CodeSignatureIDs", texts(&["com.example.tool"]))]),
            ),
        ]));
        let list = binary(&Plist::List(vec![dict(&[
            ("Description", text("OSX.Example.A")),
            (
                "LaunchServices",
                dict(&[("LSItemContentType", text("com.apple.application-bundle"))]),
            ),
            ("Matches", Plist::List(vec![dict(&[]), dict(&[])])),
        ])]));
        let rules = "import \"hash\"\nprivate rule Macho\n{\n condition: true\n}\n\
            rule XProtect_MACOS_EXAMPLE_A {\n strings: $a = \"rule of thumb\"\n}\nrule Other: tag\n{\n}\n";
        let entries = Xprotect
            .parse(&[
                SourceFile::from_bytes(format!("{bundle}/Info.plist"), info),
                SourceFile::from_bytes(format!("{bundle}/Resources/XProtect.meta.plist"), meta),
                SourceFile::from_bytes(format!("{bundle}/Resources/XProtect.plist"), list),
                SourceFile::from_bytes(
                    format!("{bundle}/Resources/XProtect.yara"),
                    rules.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(format!("{bundle}/Resources/XProtect.plist"), b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("xprotect", Xprotect.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["kind"].as_str().unwrap_or("-"),
                    e["item"].as_str().unwrap_or("-"),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("bundle_version", "com.apple.XProtect"),
                ("definitions_version", "-"),
                ("java_minimum", "java"),
                ("blocked_extension", "com.example.badext"),
                ("plugin_minimum", "com.example.plugin"),
                ("gatekeeper_check", "com.example.tool"),
                ("signature", "OSX.Example.A"),
                ("yara_rule", "Macho"),
                ("yara_rule", "XProtect_MACOS_EXAMPLE_A"),
                ("yara_rule", "Other"),
                ("-", "-"),
            ]
        );
        assert_eq!(
            (&entries[0]["version"], &entries[0]["build"]),
            (&json!("5300"), &json!("1"))
        );
        assert_eq!(entries[1]["version"], "5300");
        assert_eq!(entries[2]["version"], "1.6.0_45");
        assert_eq!(entries[3]["detail"], "ABCDE12345");
        assert_eq!(entries[4]["version"], "11.2");
        assert_eq!(entries[6]["detail"], "com.apple.application-bundle");
        assert_eq!(entries[6]["matches"], 2);
        assert!(entries[10]["error"].is_string());
    }

    #[test]
    fn a_crash_report_says_what_ended_why_and_who_started_it() {
        let head = json!({"app_name": "notes", "timestamp": "2024-02-29 19:00:01.00 -0500",
            "app_version": "2.1", "build_version": "210", "bug_type": "309",
            "os_version": "macOS 14.3 (23D56)", "incident_id": "0A1B2C3D-0000-0000-0000-000000000001",
            "name": "notes"});
        let body = json!({"captureTime": "2024-02-29 19:00:00.2500 -0500",
            "procLaunch": "2024-02-29 18:59:00.0000 -0500", "procName": "notes",
            "procPath": "/Applications/Notes Example.app/Contents/MacOS/notes", "pid": 4242,
            "userID": 501, "parentProc": "launchd", "parentPid": 1, "responsibleProc": "Terminal",
            "responsiblePid": 600, "cpuType": "ARM-64", "translated": false,
            "bundleInfo": {"CFBundleIdentifier": "com.example.notes"},
            "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "codes": "0x0000000000000001, 0x0000000000000000"},
            "faultingThread": 3,
            "termination": {"namespace": "SIGNAL", "indicator": "Segmentation fault: 11", "byProc": "exc handler", "byPid": 4242},
            "codeSigningID": "com.example.notes", "codeSigningTeamID": "ABCDE12345"});
        let report = format!("{head}\n{}", serde_json::to_string_pretty(&body).unwrap());
        let jetsam = "{\"bug_type\":\"298\",\"timestamp\":\"2024-03-01 00:00:00.00 +0000\",\"os_version\":\"macOS 14.3 (23D56)\",\"incident_id\":\"0A1B\"}\n{\"largestProcess\": \"notes\", \"processes\": []}";
        let entries = CrashReports
            .parse(&[
                SourceFile::from_bytes(
                    "/Users/ada/Library/Logs/DiagnosticReports/notes-2024-02-29-190001.ips",
                    report.into_bytes(),
                ),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/JetsamEvent-2024-03-01-000000.ips",
                    jetsam.as_bytes().to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("crash_reports", CrashReports.fields(), &entries);
        let one = &entries[0];
        assert_eq!(
            (&one["report_type"], &one["bug_type"]),
            (&json!("crash"), &json!("309"))
        );
        assert_eq!(one["username"], "ada");
        assert_eq!(one["time"], MARCH_MS + 250);
        assert_eq!(one["launched"], MARCH_MS - 60_000);
        assert_eq!(one["process_name"], "notes");
        assert_eq!(
            one["process_path"],
            "/Applications/Notes Example.app/Contents/MacOS/notes"
        );
        assert_eq!(one["bundle_id"], "com.example.notes");
        assert_eq!(
            (&one["app_version"], &one["build_version"]),
            (&json!("2.1"), &json!("210"))
        );
        assert_eq!(one["crashed_thread"], 3);
        assert_eq!(
            (&one["pid"], &one["user_id"]),
            (&json!(4242), &json!("501"))
        );
        assert_eq!(
            (&one["parent_process"], &one["parent_pid"]),
            (&json!("launchd"), &json!(1))
        );
        assert_eq!(
            (&one["responsible_process"], &one["responsible_pid"]),
            (&json!("Terminal"), &json!(600))
        );
        assert_eq!(
            (&one["exception_type"], &one["exception_signal"]),
            (&json!("EXC_BAD_ACCESS"), &json!("SIGSEGV"))
        );
        assert_eq!(
            one["termination"],
            "SIGNAL: Segmentation fault: 11, by exc handler"
        );
        assert_eq!(
            (&one["team_id"], &one["translated"]),
            (&json!("ABCDE12345"), &json!(false))
        );
        assert_eq!(entries[1]["report_type"], "jetsam");
        assert_eq!(entries[1]["process_name"], "notes");
        assert_eq!(entries[1]["time"], MARCH_MS);
        assert_eq!(entries[1]["pid"], Value::Null);
    }

    #[test]
    fn a_report_in_words_is_read_by_its_lines() {
        let diag = "Date/Time:        2024-02-29 19:00:00.250 -0500\nEnd time:         2024-02-29 19:00:10.000 -0500\n\
            OS Version:       macOS 14.3 (Build 23D56)\nArchitecture:     arm64e\nIncident Identifier: 0A1B\n\n\
            Command:          indexer\nPath:             /usr/local/bin/indexer\nIdentifier:       com.example.indexer\n\
            Version:          1.0 (1)\nTeam ID:          ABCDE12345\nParent:           launchd [1]\nPID:              777\n\n\
            Event:            disk writes\nAction taken:     none\nWrites:           1073.75 MB of file backed memory\n";
        let crash = "Process:               notes [4242]\nPath:                  /Applications/Notes.app/Contents/MacOS/notes\n\
            Identifier:            com.example.notes\nVersion:               2.1 (210)\nCode Type:             X86-64 (Native)\n\
            Parent Process:        launchd [1]\nResponsible:           Terminal [600]\nUser ID:               501\n\n\
            Date/Time:             2024-03-01 00:00:00.000 +0000\nOS Version:            Mac OS X 10.15.7 (19H2)\n\n\
            Exception Type:        EXC_CRASH (SIGABRT)\nException Codes:       0x0000000000000000, 0x0000000000000000\n\
            Termination Reason:    Namespace SIGNAL, Code 0x6\n\nThread 0 Crashed:\n0   libsystem_kernel.dylib  0x1 __pthread_kill + 10\n";
        let entries = CrashReports
            .parse(&[
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/indexer_2024-02-29-190010_host.diag",
                    diag.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/notes_2024-03-01-000000_host.crash",
                    crash.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/notes.crash",
                    b"nothing here\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("crash_reports", CrashReports.fields(), &entries);
        let one = &entries[0];
        assert_eq!(one["report_type"], "diagnostic");
        assert_eq!(one["time"], MARCH_MS + 250);
        assert_eq!(one["process_name"], "indexer");
        assert_eq!(one["process_path"], "/usr/local/bin/indexer");
        assert_eq!(
            (&one["parent_process"], &one["parent_pid"]),
            (&json!("launchd"), &json!(1))
        );
        assert_eq!(one["pid"], 777);
        assert_eq!(
            (&one["event"], &one["action_taken"]),
            (&json!("disk writes"), &json!("none"))
        );
        let two = &entries[1];
        assert_eq!(two["report_type"], "crash");
        assert_eq!(
            (&two["process_name"], &two["pid"]),
            (&json!("notes"), &json!(4242))
        );
        assert_eq!(
            (&two["responsible_process"], &two["responsible_pid"]),
            (&json!("Terminal"), &json!(600))
        );
        assert_eq!(two["user_id"], "501");
        assert_eq!(two["exception_type"], "EXC_CRASH (SIGABRT)");
        assert_eq!(two["termination"], "Namespace SIGNAL, Code 0x6");
        assert_eq!(two["cpu_type"], "X86-64 (Native)");
        assert_eq!(two["time"], MARCH_MS);
        assert!(entries[2]["error"].is_string());
    }

    /// Reads this Mac's own files and prints counts: for looking at real
    /// ones by hand.
    #[test]
    #[ignore]
    fn real() {
        let read = |paths: Vec<String>| -> Vec<SourceFile> {
            paths
                .iter()
                .filter_map(|path| {
                    Some(SourceFile::from_bytes(
                        path.clone(),
                        std::fs::read(path).ok()?,
                    ))
                })
                .collect()
        };
        let inside = |folder: &str| -> Vec<String> {
            std::fs::read_dir(folder)
                .map(|found| {
                    found
                        .flatten()
                        .map(|item| item.path().display().to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        let count = |entries: &[Value], field: &str| {
            let mut seen = std::collections::BTreeMap::new();
            for entry in entries {
                *seen
                    .entry(entry[field].as_str().unwrap_or("-").to_string())
                    .or_insert(0) += 1;
            }
            seen
        };
        let bundle = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents";
        let mut files = inside(&format!("{bundle}/Resources"));
        files.retain(|f| {
            ["XProtect.plist", "XProtect.meta.plist", "XProtect.yara"]
                .iter()
                .any(|n| f.ends_with(n))
        });
        files.push(format!("{bundle}/Info.plist"));
        let entries = Xprotect.parse(&read(files)).unwrap();
        println!(
            "xprotect: {} entries {:?}",
            entries.len(),
            count(&entries, "kind")
        );
        let home = std::env::var("HOME").unwrap_or_default();
        let mut reports = inside("/Library/Logs/DiagnosticReports");
        reports.extend(inside(&format!("{home}/Library/Logs/DiagnosticReports")));
        let entries = CrashReports.parse(&read(reports)).unwrap();
        let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
        let filled = |field: &str| entries.iter().filter(|e| !e[field].is_null()).count();
        println!(
            "crash_reports: {} entries, {failed} with an error, {:?}",
            entries.len(),
            count(&entries, "report_type")
        );
        for field in [
            "time",
            "process_name",
            "process_path",
            "pid",
            "parent_process",
            "event",
            "action_taken",
            "exception_type",
            "os_version",
        ] {
            println!("  {field}: {}", filled(field));
        }
    }
}
