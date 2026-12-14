//! The files Microsoft Office was let open on a Mac.
//!
//! Each Office program runs shut off from the user's files, and is let
//! at a file or folder only when the user picks it: opens it, saves to
//! it, or says yes when asked. The program keeps each such leave so it
//! need not ask again, in `com.microsoft.<Program>.securebookmarks.plist`
//! in its own container. That makes the list an account of the
//! documents and folders the user worked with in that program, kept
//! long after the menu of recent files has turned over.
//!
//! `office_file_access`: one entry for each file or folder.
//!   program             `Word`, `Excel`, `Powerpoint`, `Outlook`...
//!   target              the file or folder, as a path
//!   url                 the same as the list has it
//!   last_used           when the program last used its leave, UTC
//!                       epoch ms
//!   identifier          the leave's own identifier
//!   volume_name, volume_uuid, target_created, inode
//!                       what the kept bookmark says of the file and
//!                       the volume it is on, which tells a file on a
//!                       removable or network volume from one on the
//!                       Mac's own
//!   error               a list, or one bookmark, that could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
use crate::plist::{self, Plist};
use crate::recent_items::bookmark;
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
    "program",
    "target",
    "url",
    "last_used",
    "identifier",
    "volume_name",
    "volume_uuid",
    "target_created",
    "inode",
    "error",
];

/// A `file://` address as the path it names, with `%20` and the like
/// put back.
fn path_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("file://")?;
    let rest = &rest[rest.find('/')?..];
    let bytes = rest.as_bytes();
    let mut plain = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let pair = (bytes[at] == b'%')
            .then(|| rest.get(at + 1..at + 3))
            .flatten();
        match pair.and_then(|pair| u8::from_str_radix(pair, 16).ok()) {
            Some(byte) => {
                plain.push(byte);
                at += 3;
            }
            None => {
                plain.push(bytes[at]);
                at += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&plain).into_owned())
}

pub struct OfficeFileAccess;

impl Parser for OfficeFileAccess {
    fn artifact_id(&self) -> &'static str {
        "office_file_access"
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
            let list = match plist::read(&bytes_of(source)?) {
                Ok(list) => list,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why));
                    continue;
                }
            };
            // `com.microsoft.Word.securebookmarks.plist`
            let program = file_name(&source.original_path)
                .strip_prefix("com.microsoft.")
                .and_then(|name| name.split('.').next());
            for (url, leave) in list.pairs() {
                let mut entry = begin(source, FIELDS);
                entry.insert("program".into(), json!(program));
                entry.insert("url".into(), json!(url));
                entry.insert("target".into(), json!(path_of(url)));
                entry.insert(
                    "last_used".into(),
                    json!(leave.get("kLastUsedDateKey").and_then(Plist::time)),
                );
                entry.insert(
                    "identifier".into(),
                    json!(leave.get("kUUIDKey").and_then(Plist::text)),
                );
                if let Some(Plist::Data(bytes)) = leave.get("kBookmarkDataKey") {
                    match bookmark(bytes) {
                        Ok(read) => {
                            entry.insert("volume_name".into(), json!(read.volume_name));
                            entry.insert("volume_uuid".into(), json!(read.volume_uuid));
                            entry.insert("target_created".into(), json!(read.created));
                            entry.insert("inode".into(), json!(read.inode));
                            if entry["target"].is_null() {
                                entry.insert("target".into(), json!(read.path));
                            }
                        }
                        Err(why) => {
                            entry.insert(
                                "error".into(),
                                json!(format!("its bookmark could not be read: {why}")),
                            );
                        }
                    }
                }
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
    use crate::recent_items::build::{bookmark as made_bookmark, B};

    #[test]
    fn each_file_office_was_let_open_is_an_entry() {
        let kept = made_bookmark(&[
            (0x1004, B::Texts(&["Volumes", "KEY", "Q3 plan.docx"])),
            (0x2010, B::Text("KEY")),
        ]);
        let list = binary(&dict(&[
            (
                "file:///Volumes/KEY/Q3%20plan.docx",
                dict(&[
                    ("kBookmarkDataKey", Plist::Data(kept)),
                    ("kLastUsedDateKey", Plist::Date(Some(1_700_000_000_000))),
                    ("kUUIDKey", text("11111111-2222-3333-4444-555555555555")),
                ]),
            ),
            (
                "file:///Users/ada/Documents/",
                dict(&[("kBookmarkDataKey", Plist::Data(b"nope".to_vec()))]),
            ),
        ]));
        let place = "/Users/ada/Library/Containers/com.microsoft.Word/Data/Library/Preferences/com.microsoft.Word.securebookmarks.plist";
        let entries = OfficeFileAccess
            .parse(&[
                SourceFile::from_bytes(place, list),
                SourceFile::from_bytes("/x.plist", b"not one".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("office_file_access", OfficeFileAccess.fields(), &entries);
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(
            (&first["program"], &first["username"]),
            (&json!("Word"), &json!("ada"))
        );
        assert_eq!(
            (&first["target"], &first["volume_name"]),
            (&json!("/Volumes/KEY/Q3 plan.docx"), &json!("KEY"))
        );
        assert_eq!(
            (&first["last_used"], &first["error"]),
            (&json!(1_700_000_000_000_i64), &Value::Null)
        );
        assert_eq!(
            first["identifier"],
            json!("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(entries[1]["target"], json!("/Users/ada/Documents/"));
        assert!(entries[1]["error"].as_str().unwrap().contains("bookmark"));
        assert!(entries[2]["error"].is_string() && entries[2]["program"].is_null());
    }
}
