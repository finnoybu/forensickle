//! What the malware protection reported to the person, on the versions
//! of macOS that wrote a report file for it.
//!
//! `xprotect_reports`: one entry for each report under a person's or the
//! machine's `Library/Logs/DiagnosticReports` named for XProtect. Until
//! macOS 10.15 the protection wrote a property list there when it found
//! something and the person was shown a warning: what was found, and
//! what the person chose to do. Later versions keep that in a database
//! (`xprotect_events`) instead, and the folder may hold old reports
//! still. The report's keys have changed between versions, so every key
//! is kept under `details`, and the three an examiner asks for first are
//! given by name where the report has them.
//!
//! Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                        the report
//!   malware_name         what was found, as the protection names it
//!   user_action          what the person chose
//!   time                 when, as the report gives it; else the file's
//!                        own time
//!   details              every key of the report, by name
//!   error

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "malware_name",
    "user_action",
    "time",
    "details",
    "error",
];

/// The first of `names` the report has a text under.
fn first_text<'a>(top: &'a Plist, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| top.get(name).and_then(Plist::text))
}

pub struct XprotectReports;

impl XprotectReports {
    fn read(source: &SourceFile, bytes: &[u8]) -> Result<Value, String> {
        let top = plist::read(bytes)?;
        if top.pairs().is_empty() {
            return Err("not a report: the property list has no keys".to_string());
        }
        let mut entry = begin(source, FIELDS);
        entry.insert(
            "malware_name".into(),
            json!(first_text(
                &top,
                &["XProtectMalwareType", "MalwareName", "Name", "name"]
            )),
        );
        entry.insert(
            "user_action".into(),
            json!(first_text(
                &top,
                &["XProtectUserAction", "UserAction", "user_action"]
            )),
        );
        let time = ["XProtectTimestamp", "Timestamp", "Date", "date"]
            .iter()
            .find_map(|name| top.get(name).and_then(Plist::time))
            .or(source.modified);
        entry.insert("time".into(), json!(time));
        entry.insert("details".into(), top.to_json());
        Ok(Value::Object(entry))
    }
}

impl Parser for XprotectReports {
    fn artifact_id(&self) -> &'static str {
        "xprotect_reports"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match Self::read(source, &bytes_of(source)?) {
                Ok(entry) => entries.push(entry),
                Err(why) => entries.push(failed(source, FIELDS, why)),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};

    #[test]
    fn a_report_is_given_with_what_was_found_and_what_was_done() {
        let raw = binary(&dict(&[
            ("XProtectMalwareType", text("OSX.Example.A")),
            ("XProtectUserAction", text("Moved to Trash")),
            ("LSQuarantineAgentName", text("Safari")),
            (
                "LSQuarantineDataURLString",
                text("https://example.org/x.dmg"),
            ),
        ]));
        let path = "/Users/ada/Library/Logs/DiagnosticReports/XProtect_2019-05-01-101010_Mac.diag";
        let mut source = SourceFile::from_bytes(path, raw);
        source.modified = Some(1_556_705_410_000);
        let entries = XprotectReports
            .parse(&[
                source,
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/XProtect_bad.diag",
                    b"not a list".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("xprotect_reports", XprotectReports.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (
                &first["malware_name"],
                &first["user_action"],
                &first["time"],
                &first["username"]
            ),
            (
                &json!("OSX.Example.A"),
                &json!("Moved to Trash"),
                &json!(1_556_705_410_000i64),
                &json!("ada")
            )
        );
        assert_eq!(first["details"]["LSQuarantineAgentName"], "Safari");
        assert!(entries[1]["error"].is_string());
    }
}
