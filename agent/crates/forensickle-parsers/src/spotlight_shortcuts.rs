//! Spotlight shortcuts: what a person typed into Spotlight and what they
//! chose from the results.
//!
//! Spotlight remembers, for each thing typed, the result that was picked,
//! so that it can offer it first the next time. The record is one
//! property list, `com.apple.spotlight.Shortcuts.v3`, in
//! `~/Library/Group Containers/group.com.apple.spotlight` on current
//! versions of macOS and in `~/Library/Application Support` on older
//! ones. It is a dictionary from what was typed to what was picked.
//!
//! Only the latest pick for a thing typed is kept: typing the same
//! letters and picking something else replaces it.
//!
//! One entry for each thing typed. Entry fields:
//!   source, username   the file, and whose it is
//!   file_modified      when the file was last written, UTC epoch ms
//!   typed              what was typed, as far as it had been typed when
//!                      the result was picked
//!   display_name       the name of the result picked
//!   url                the result as the file names it: on current
//!                      versions a path, on older ones an address
//!   identifier         what the result is known by, where the file
//!                      gives it: for an application, its bundle
//!   path               the file or application, where the address is
//!                      of one
//!   last_used          when it was last picked, UTC epoch ms
//!   on_disk_...        what is at `path` now, looked up on the endpoint
//!   error              why the file could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::plist::Plist;
use crate::psreadline::username_from_path;
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct SpotlightShortcuts;

const OWN: [&str; 10] = [
    "source",
    "username",
    "file_modified",
    "typed",
    "display_name",
    "url",
    "identifier",
    "path",
    "last_used",
    "error",
];
const COUNT: usize = OWN.len() + crate::ON_DISK_FIELDS.len();

const FIELDS: [&str; COUNT] = {
    let mut fields = [""; COUNT];
    let mut at = 0;
    while at < OWN.len() {
        fields[at] = OWN[at];
        at += 1;
    }
    let mut index = 0;
    while index < crate::ON_DISK_FIELDS.len() {
        fields[at] = crate::ON_DISK_FIELDS[index];
        at += 1;
        index += 1;
    }
    fields
};

/// The path a `file:` address is of, with what the address wrote as
/// `%20` and the like put back.
pub(crate) fn file_path(url: &str) -> Option<String> {
    // Spotlight writes the path itself, with no `file:` before it.
    if url.starts_with('/') {
        return Some(url.to_string());
    }
    let rest = url.strip_prefix("file://")?;
    // What stands before the path is the machine, and is empty or
    // `localhost` for this one.
    let path = &rest[rest.find('/')?..];
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |index: usize| {
            bytes
                .get(index)
                .and_then(|byte| (*byte as char).to_digit(16))
        };
        match (bytes[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, _, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    let path = String::from_utf8_lossy(&out).into_owned();
    // A folder's address ends in a stroke that its path does not.
    Some(match path.strip_suffix('/') {
        Some(short) if !short.is_empty() => short.to_string(),
        _ => path,
    })
}

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in OWN {
        entry.insert(field.to_string(), Value::Null);
    }
    blank_on_disk(&mut entry);
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("file_modified".into(), json!(source.modified));
    entry
}

impl Parser for SpotlightShortcuts {
    fn artifact_id(&self) -> &'static str {
        "spotlight_shortcuts"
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
            let bytes = bytes_of(source)?;
            let read = crate::plist::read(&bytes).and_then(|top| match top {
                Plist::Dict(_) => Ok(top),
                _ => Err("not Spotlight's list of shortcuts".to_string()),
            });
            let top = match read {
                Ok(top) => top,
                Err(why) => {
                    let mut entry = begin(source);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            for (typed, picked) in top.pairs() {
                let text = |name: &str| picked.get(name).and_then(Plist::text);
                let url = text("URL");
                let mut entry = begin(source);
                entry.insert("typed".into(), json!(typed));
                entry.insert("display_name".into(), json!(text("DISPLAY_NAME")));
                entry.insert("url".into(), json!(url));
                entry.insert("identifier".into(), json!(text("IDENTIFIER")));
                entry.insert("path".into(), json!(url.and_then(file_path)));
                entry.insert(
                    "last_used".into(),
                    json!(picked.get("LAST_USED").and_then(Plist::time)),
                );
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    const FOLDER: &str = "/Users/ada/Library/Group Containers/group.com.apple.spotlight";

    #[test]
    fn each_thing_typed_is_given_with_what_was_picked() {
        let list = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>term</key>
<dict>
  <key>DISPLAY_NAME</key><string>Terminal</string>
  <key>IDENTIFIER</key><string>com.example.terminal</string>
  <key>LAST_USED</key><date>2024-03-01T00:00:00Z</date>
  <key>URL</key><string>/System/Applications/Utilities/Terminal.app</string>
</dict>
<key>font b</key>
<dict>
  <key>DISPLAY_NAME</key><string>Font Book</string>
  <key>LAST_USED</key><date>2024-03-01T00:01:00Z</date>
  <key>URL</key><string>file:///System/Applications/Font%20Book.app</string>
</dict>
<key>exam</key>
<dict>
  <key>DISPLAY_NAME</key><string>example.com</string>
  <key>URL</key><string>https://example.com/</string>
</dict>
</dict></plist>"#;
        let entries = SpotlightShortcuts
            .parse(&[
                SourceFile::from_bytes(
                    format!("{FOLDER}/com.apple.spotlight.Shortcuts.v3"),
                    list.to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Application Support/com.apple.spotlight.Shortcuts",
                    b"<plist><array/></plist>".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("spotlight_shortcuts", SpotlightShortcuts.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["typed"], "term");
        assert_eq!(entries[0]["display_name"], "Terminal");
        assert_eq!(entries[0]["identifier"], "com.example.terminal");
        assert_eq!(entries[1]["identifier"], Value::Null);
        assert_eq!(
            entries[0]["path"],
            "/System/Applications/Utilities/Terminal.app"
        );
        assert_eq!(entries[0]["last_used"], 1_709_251_200_000i64);
        assert_eq!(entries[1]["typed"], "font b");
        assert_eq!(entries[1]["path"], "/System/Applications/Font Book.app");
        assert_eq!(entries[1]["last_used"], 1_709_251_260_000i64);
        // What is not a file has an address and no path.
        assert_eq!(entries[2]["url"], "https://example.com/");
        assert_eq!(entries[2]["path"], Value::Null);
        assert_eq!(entries[2]["last_used"], Value::Null);
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn an_address_of_a_file_gives_its_path() {
        assert_eq!(file_path("file:///a/b%20c").as_deref(), Some("/a/b c"));
        assert_eq!(file_path("file://localhost/a/").as_deref(), Some("/a"));
        assert_eq!(file_path("file:///").as_deref(), Some("/"));
        assert_eq!(file_path("file:///a%2").as_deref(), Some("/a%2"));
        assert_eq!(
            file_path("/Applications/A B.app").as_deref(),
            Some("/Applications/A B.app")
        );
        assert_eq!(file_path("https://example.com/"), None);
    }
}
