//! Which programs may know where a Mac is, and when each last asked.
//!
//! The location service keeps a list of every program that has asked
//! for the Mac's place, whether it was allowed, and when it was last
//! being told. Only the system can read it, and the list that the
//! other permissions are in does not have it.
//!
//! `location_services`: one entry for each program in the list, and one
//! for each of the service's own settings.
//!   source
//!   record_type         `program` or `setting`
//!   client              what the service calls the program
//!   bundle_id, bundle_path, executable
//!                       the program
//!   authorized          whether it may know, where the list says so
//!   authorization       the same as a number, as the service gives it
//!   registered          whether it is set up to ask. macOS 12 has a text
//!                       here, empty or the program's path, which is in
//!                       `details`
//!   last_started, last_stopped
//!                       when it was last being told, UTC epoch ms
//!   times               every time the list has for it, by name: for
//!                       some kinds of use there are others
//!   key, value          a setting: `LocationServicesEnabled` is
//!                       whether the service is on at all
//!   details             what else the list says of a program
//!   file_modified       when the file was last written
//!   error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::plist::{self, mac_time, Plist};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "record_type",
    "client",
    "bundle_id",
    "bundle_path",
    "executable",
    "authorized",
    "authorization",
    "registered",
    "last_started",
    "last_stopped",
    "times",
    "key",
    "value",
    "details",
    "file_modified",
    "error",
];

fn start(source: &SourceFile) -> Map<String, Value> {
    let mut entry = blank(source, FIELDS);
    // The list is the system's own, and says of nobody whose it is.
    entry.remove("username");
    entry.remove("user_sid");
    entry.insert("file_modified".into(), json!(source.modified));
    entry
}

/// A time, as a date or as seconds since the start of 2001.
fn time(value: &Plist) -> Option<i64> {
    match value {
        Plist::Real(seconds) => mac_time(*seconds),
        Plist::Integer(seconds) => mac_time(*seconds as f64),
        other => other.time(),
    }
}

fn program(source: &SourceFile, client: &str, about: &Plist) -> Value {
    let mut entry = start(source);
    entry.insert("record_type".into(), json!("program"));
    entry.insert("client".into(), json!(client));
    let (mut times, mut details) = (Map::new(), Map::new());
    for (name, value) in about.pairs() {
        let field = match name.as_str() {
            "BundleId" => "bundle_id",
            "BundlePath" => "bundle_path",
            "Executable" => "executable",
            "Authorized" => "authorized",
            "Authorization" => "authorization",
            "Registered" => "registered",
            _ => {
                let is_time = name.ends_with("TimeStarted") || name.ends_with("TimeStopped");
                match time(value).filter(|_| is_time) {
                    Some(when) => times.insert(name.clone(), json!(when)),
                    None => details.insert(name.clone(), value.to_json()),
                };
                continue;
            }
        };
        let value = match field {
            "authorized" | "registered" => match value.boolean() {
                Some(flag) => json!(flag),
                // Not a flag on this version: kept as it is.
                None => {
                    details.insert(name.clone(), value.to_json());
                    continue;
                }
            },
            _ => value.to_json(),
        };
        entry.insert(field.into(), value);
    }
    for (name, field) in [
        ("LocationTimeStarted", "last_started"),
        ("LocationTimeStopped", "last_stopped"),
    ] {
        entry.insert(field.into(), times.get(name).cloned().unwrap_or_default());
    }
    if !times.is_empty() {
        entry.insert("times".into(), Value::Object(times));
    }
    if !details.is_empty() {
        entry.insert("details".into(), Value::Object(details));
    }
    Value::Object(entry)
}

pub struct LocationServices;

impl Parser for LocationServices {
    fn artifact_id(&self) -> &'static str {
        "location_services"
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
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    let mut entry = start(source);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            let programs = source.original_path.ends_with("/clients.plist");
            for (key, value) in top.pairs() {
                // Beside the programs the list may hold a mark of its own.
                if programs && matches!(value, Plist::Dict(_)) {
                    entries.push(program(source, key, value));
                    continue;
                }
                let mut entry = start(source);
                entry.insert("record_type".into(), json!("setting"));
                entry.insert("key".into(), json!(key));
                entry.insert("value".into(), value.to_json());
                entries.push(Value::Object(entry));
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
    fn programs_and_settings_are_entries() {
        let list = dict(&[
            (
                "com.example.maps",
                dict(&[
                    ("BundleId", text("com.example.maps")),
                    ("BundlePath", text("/Applications/Maps Example.app")),
                    ("Authorized", Plist::Bool(true)),
                    ("Registered", Plist::Integer(1)),
                    ("LocationTimeStarted", Plist::Real(721_692_800.0)),
                    ("LocationTimeStopped", Plist::Real(721_692_860.5)),
                    ("FenceTimeStopped", Plist::Integer(721_692_861)),
                    ("Whitelisted", Plist::Bool(false)),
                ]),
            ),
            (
                "com.example.never",
                dict(&[
                    ("Authorized", Plist::Bool(false)),
                    ("Registered", text("/Applications/Never.app")),
                ]),
            ),
            ("Version", Plist::Integer(3)),
        ]);
        let settings = dict(&[("LocationServicesEnabled", Plist::Integer(1))]);
        let folder = "/private/var/db/locationd";
        let entries = LocationServices
            .parse(&[
                SourceFile::from_bytes(format!("{folder}/clients.plist"), binary(&list)),
                SourceFile::from_bytes(
                    format!("{folder}/Library/Preferences/ByHost/com.apple.locationd.AB-12.plist"),
                    binary(&settings),
                ),
                SourceFile::from_bytes(format!("{folder}/clients.plist"), b"odd".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("location_services", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let maps = &entries[0];
        assert_eq!(
            (&maps["record_type"], &maps["client"], &maps["bundle_id"]),
            (
                &json!("program"),
                &json!("com.example.maps"),
                &json!("com.example.maps")
            )
        );
        assert_eq!(
            (&maps["authorized"], &maps["registered"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(
            (&maps["last_started"], &maps["last_stopped"]),
            (&json!(1_700_000_000_000_i64), &json!(1_700_000_060_500_i64))
        );
        assert_eq!(
            maps["times"]["FenceTimeStopped"],
            json!(1_700_000_061_000_i64)
        );
        assert_eq!(maps["details"], json!({"Whitelisted": false}));
        assert_eq!(
            (&entries[1]["authorized"], &entries[1]["last_stopped"]),
            (&json!(false), &Value::Null)
        );
        // As macOS 12 has it.
        assert_eq!(
            (&entries[1]["registered"], &entries[1]["details"]),
            (
                &Value::Null,
                &json!({"Registered": "/Applications/Never.app"})
            )
        );
        assert_eq!(entries[2]["record_type"], "setting");
        assert_eq!(
            (&entries[3]["key"], &entries[3]["value"]),
            (&json!("LocationServicesEnabled"), &json!(1))
        );
        assert!(entries[4]["error"].is_string());
    }
}
