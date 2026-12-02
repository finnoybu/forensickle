//! Windows Timeline: the record Windows keeps of what a user did, so that
//! it can offer to pick it up again.
//!
//! Each account has a small database, `ActivitiesCache.db`, in which
//! Windows notes activities as they happen: a program brought to the
//! front and for how long, a file or page opened in a program that reports
//! it, text copied to the clipboard. Each has a start and end time, the
//! program, and a description the program supplied (a document's name and
//! where it is). Windows 10 showed these as the Timeline; Windows 11 no
//! longer shows them but still keeps the database for some of them.
//!
//! The database has a table of activities and a table of changes to them
//! not yet applied (`ActivityOperation`), with nearly the same columns.
//! Both are reported, told apart by `table`.
//!
//! Entry fields:
//!   source, username, user_sid   the database, and whose profile it is in
//!   account             the folder the database is in: `L.` and the user
//!                       name for a local account, a number for a
//!                       Microsoft account
//!   table               `activity` or `operation`
//!   id                  the activity's identifier
//!   activity_type       what kind, as Windows' number
//!   activity_type_name  the same in a word for the kinds known: open (a
//!                       file or page was opened), in_focus (a program had
//!                       the user's attention), clipboard, copy_paste,
//!                       notification
//!   application         the program, picked from `app_id`: a path, or a
//!                       packaged app's name
//!   app_id              every name Windows has for the program, as it
//!                       stores them
//!   display_text, description, content_uri, app_display_name
//!                       what the program said the activity was: usually a
//!                       document's name, its location, and the program's
//!                       own name
//!   device_platform, time_zone  from the same description
//!   payload             that description whole, as stored
//!   clipboard_payload   what was copied, as stored
//!   clipboard_text      the text among it, decoded
//!   start_time, end_time
//!   last_modified_time, last_modified_on_client,
//!   original_last_modified_on_client, created_in_cloud, expiration_time
//!   is_local_only       true if the activity was not to be synchronised
//!   etag, package_id_hash, platform_device_id, app_activity_id,
//!   activity_status     as stored
//! for an operation, also:
//!   operation_order, operation_type, created_time,
//!   operation_expiration_time
//!   error               why a database could not be read
//!
//! Times are stored to the second, and given as UTC epoch milliseconds.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::{databases, origin};
use crate::mft::guid;
use crate::sqlite::{Database, Row};
use crate::{ParseError, Parser, SourceFile};

pub struct Timeline;

const FIELDS: [&str; 37] = [
    "source",
    "username",
    "user_sid",
    "account",
    "table",
    "id",
    "activity_type",
    "activity_type_name",
    "application",
    "app_id",
    "display_text",
    "description",
    "content_uri",
    "app_display_name",
    "device_platform",
    "time_zone",
    "payload",
    "clipboard_payload",
    "clipboard_text",
    "start_time",
    "end_time",
    "last_modified_time",
    "last_modified_on_client",
    "original_last_modified_on_client",
    "created_in_cloud",
    "expiration_time",
    "is_local_only",
    "etag",
    "package_id_hash",
    "platform_device_id",
    "app_activity_id",
    "activity_status",
    "operation_order",
    "operation_type",
    "created_time",
    "operation_expiration_time",
    "error",
];

fn type_name(kind: i64) -> Option<&'static str> {
    Some(match kind {
        2 => "notification",
        5 => "open",
        6 => "in_focus",
        10 => "clipboard",
        16 => "copy_paste",
        _ => return None,
    })
}

/// A property of a JSON object, whatever the case of its name: text as it
/// is, anything else as it is written.
fn property(object: &Value, name: &str) -> Option<String> {
    object
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| match value {
            Value::String(text) => Some(text.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        })
}

/// The program an activity belongs to. Windows stores a name for it on
/// each platform it knows the program by; the path on this one is the
/// most use, then the packaged app's name, then whatever comes first.
fn application(app_id: &str) -> Option<String> {
    let listed: Value = serde_json::from_str(app_id).ok()?;
    let apps: Vec<(String, String)> = listed
        .as_array()?
        .iter()
        .filter(|app| app.is_object())
        .map(|app| {
            (
                property(app, "platform").unwrap_or_default(),
                property(app, "application").unwrap_or_default(),
            )
        })
        .collect();
    let on = |wanted: &[&str]| {
        apps.iter()
            .find(|(platform, _)| wanted.iter().any(|w| platform.eq_ignore_ascii_case(w)))
    };
    on(&["windows_win32", "x_exe_path"])
        .or_else(|| on(&["windows_universal"]))
        .or_else(|| apps.first())
        .map(|(_, application)| application.clone())
}

/// Bytes from the text that stands for them, four characters to three
/// bytes. `None` if the text is not that.
pub(crate) fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut held) = (0u32, 0u32);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = (bits << 6) | value as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    Some(out)
}

/// The text among what was copied: each format that is text, decoded.
fn clipboard_text(payload: &str) -> Option<String> {
    let listed: Value = serde_json::from_str(payload).ok()?;
    let texts: Vec<String> = listed
        .as_array()?
        .iter()
        .filter(|item| item.is_object())
        .filter_map(|item| {
            let format = property(item, "formatName");
            if format.is_some_and(|format| !format.to_ascii_lowercase().contains("text")) {
                return None;
            }
            let bytes = base64(&property(item, "content")?)?;
            String::from_utf8(bytes)
                .ok()
                .map(|text| text.trim_end_matches('\0').to_string())
        })
        .collect();
    (!texts.is_empty()).then(|| texts.join(" | "))
}

fn read(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let seconds = |row: &Row<'_>, column: &str| {
        row.integer(column)
            .filter(|seconds| *seconds != 0)
            .map(|seconds| seconds.saturating_mul(1000))
    };
    for (table, name) in [("Activity", "activity"), ("ActivityOperation", "operation")] {
        if !database.has_table(table) {
            continue;
        }
        database.rows(table, &mut |_, row| {
            let mut entry = blank(source);
            entry.insert("table".into(), json!(name));
            entry.insert("id".into(), json!(row.blob("Id").and_then(guid)));
            let kind = row.integer("ActivityType");
            entry.insert("activity_type".into(), json!(kind));
            entry.insert("activity_type_name".into(), json!(kind.and_then(type_name)));
            let app_id = row.string("AppId");
            entry.insert(
                "application".into(),
                json!(app_id.as_deref().and_then(application)),
            );
            entry.insert("app_id".into(), json!(app_id));
            let payload = row.string("Payload");
            let described: Option<Value> = payload
                .as_deref()
                .and_then(|payload| serde_json::from_str(payload).ok());
            let said = |name: &str| described.as_ref().and_then(|d| property(d, name));
            entry.insert("display_text".into(), json!(said("displayText")));
            entry.insert("description".into(), json!(said("description")));
            entry.insert("content_uri".into(), json!(said("contentUri")));
            entry.insert("app_display_name".into(), json!(said("appDisplayName")));
            entry.insert("device_platform".into(), json!(said("devicePlatform")));
            entry.insert("time_zone".into(), json!(said("userTimezone")));
            // A description that is not text is said to be there, not shown.
            entry.insert(
                "payload".into(),
                json!(payload.or_else(|| row
                    .blob("Payload")
                    .filter(|bytes| !bytes.is_empty())
                    .map(|bytes| format!("(binary, {} bytes)", bytes.len())))),
            );
            let copied = row.string("ClipboardPayload").filter(|c| !c.is_empty());
            entry.insert(
                "clipboard_text".into(),
                json!(copied.as_deref().and_then(clipboard_text)),
            );
            entry.insert("clipboard_payload".into(), json!(copied));
            for (field, column) in [
                ("start_time", "StartTime"),
                ("end_time", "EndTime"),
                ("last_modified_time", "LastModifiedTime"),
                ("last_modified_on_client", "LastModifiedOnClient"),
                (
                    "original_last_modified_on_client",
                    "OriginalLastModifiedOnClient",
                ),
                ("created_in_cloud", "CreatedInCloud"),
                ("expiration_time", "ExpirationTime"),
                ("created_time", "CreatedTime"),
                ("operation_expiration_time", "OperationExpirationTime"),
            ] {
                entry.insert(field.into(), json!(seconds(row, column)));
            }
            entry.insert(
                "is_local_only".into(),
                json!(row.integer("IsLocalOnly").map(|local| local != 0)),
            );
            entry.insert("etag".into(), json!(row.integer("ETag")));
            entry.insert("package_id_hash".into(), json!(row.string("PackageIdHash")));
            entry.insert(
                "platform_device_id".into(),
                json!(row.string("PlatformDeviceId")),
            );
            entry.insert("app_activity_id".into(), json!(row.string("AppActivityId")));
            entry.insert(
                "activity_status".into(),
                json!(row.integer("ActivityStatus")),
            );
            entry.insert(
                "operation_order".into(),
                json!(row.integer("OperationOrder")),
            );
            entry.insert("operation_type".into(), json!(row.integer("OperationType")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = origin(source);
    // What the browsers call a profile is here the account's folder.
    let account = entry.remove("profile").unwrap_or_default();
    entry.insert("account".into(), account);
    for field in FIELDS {
        entry.entry(field.to_string()).or_insert(Value::Null);
    }
    entry
}

impl Parser for Timeline {
    fn artifact_id(&self) -> &'static str {
        "windows_timeline"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, opened) in databases(sources)? {
            let failed = match opened {
                Ok(database) => read(source, &database, &mut entries).err(),
                Err(reason) => Some(reason),
            };
            if let Some(reason) = failed {
                let mut entry = blank(source);
                entry.insert("error".into(), json!(reason));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    const ACTIVITY: &str = "CREATE TABLE [Activity]([Id] GUID PRIMARY KEY NOT NULL, [AppId] TEXT NOT NULL, \
        [PackageIdHash] TEXT, [AppActivityId] TEXT, [ActivityType] INT NOT NULL, [ActivityStatus] INT NOT NULL, \
        [ParentActivityId] GUID, [Tag] TEXT, [Group] TEXT, [MatchId] TEXT, [LastModifiedTime] DATETIME NOT NULL, \
        [ExpirationTime] DATETIME, [Payload] BLOB, [Priority] INT, [IsLocalOnly] INT, [PlatformDeviceId] TEXT, \
        [CreatedInCloud] DATETIME, [StartTime] DATETIME, [EndTime] DATETIME, [LastModifiedOnClient] DATETIME, \
        [GroupAppActivityId] TEXT, [ClipboardPayload] BLOB, [EnterpriseId] TEXT, \
        [OriginalLastModifiedOnClient] DATETIME, [ETag] INT NOT NULL)";

    #[test]
    fn each_activity_says_what_was_done_with_which_program_and_when() {
        let app = r#"[{"application":"{6D809377-6AF0-444B-8957-A3773F02200E}\\Notepad++\\notepad++.exe","platform":"windows_win32"},{"application":"notepad++.exe","platform":"packageId"}]"#;
        let payload = r#"{"displayText":"notes.txt","description":"C:\\Users\\ada\\notes.txt","contentUri":"file:///C:/Users/ada/notes.txt","appDisplayName":"Notepad++","userTimezone":"America/New_York","devicePlatform":"Windows"}"#;
        // "secret" as the clipboard stores it.
        let copied = r#"[{"content":"c2VjcmV0","formatName":"Text"},{"content":"AAEC","formatName":"Bitmap"}]"#;
        let id: Vec<u8> = (1..=16).collect();
        let raw = database(&[(
            "Activity",
            ACTIVITY,
            vec![
                (
                    1,
                    vec![
                        V::Blob(id.clone()),
                        text(app),
                        text("hash="),
                        text("ECB32AF3"),
                        V::Integer(5),
                        V::Integer(1),
                        V::Null,
                        V::Null,
                        V::Null,
                        V::Null,
                        V::Integer(1_709_288_430),
                        V::Integer(1_711_880_430),
                        V::Blob(payload.as_bytes().to_vec()),
                        V::Integer(1),
                        V::Integer(0),
                        text("device-1"),
                        V::Integer(0),
                        V::Integer(1_709_288_400),
                        V::Integer(1_709_288_430),
                        V::Integer(1_709_288_431),
                        V::Null,
                        V::Null,
                        V::Null,
                        V::Integer(0),
                        V::Integer(42),
                    ],
                ),
                (
                    2,
                    vec![
                        V::Blob(vec![0xFF; 16]),
                        text("not a list"),
                        V::Null,
                        V::Null,
                        V::Integer(10),
                        V::Integer(1),
                        V::Null,
                        V::Null,
                        V::Null,
                        V::Null,
                        V::Integer(1_709_288_430),
                        V::Null,
                        V::Blob(vec![0xFF, 0xFE, 0x00]),
                        V::Integer(1),
                        V::Integer(1),
                        V::Null,
                        V::Integer(0),
                        V::Integer(1_709_288_400),
                        V::Integer(0),
                        V::Integer(0),
                        V::Null,
                        V::Blob(copied.as_bytes().to_vec()),
                        V::Null,
                        V::Integer(0),
                        V::Integer(43),
                    ],
                ),
            ],
        )]);
        let path =
            "C:\\Users\\ada\\AppData\\Local\\ConnectedDevicesPlatform\\L.ada\\ActivitiesCache.db";
        let entries = Timeline
            .parse(&[
                SourceFile::from_bytes(path, raw),
                SourceFile::from_bytes(format!("{path}-shm"), vec![0u8; 100]),
                SourceFile::from_bytes(
                    "C:\\Users\\bob\\x\\123\\ActivitiesCache.db",
                    vec![1u8; 300],
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("windows_timeline", Timeline.fields(), &entries);
        assert_eq!(entries.len(), 3);

        let opened = &entries[0];
        assert_eq!(opened["username"], "ada");
        assert_eq!(opened["account"], "L.ada");
        assert_eq!(opened["table"], "activity");
        assert_eq!(opened["id"], "04030201-0605-0807-090a-0b0c0d0e0f10");
        assert_eq!(opened["activity_type"], 5);
        assert_eq!(opened["activity_type_name"], "open");
        assert_eq!(
            opened["application"],
            "{6D809377-6AF0-444B-8957-A3773F02200E}\\Notepad++\\notepad++.exe"
        );
        assert_eq!(opened["display_text"], "notes.txt");
        assert_eq!(opened["description"], "C:\\Users\\ada\\notes.txt");
        assert_eq!(opened["content_uri"], "file:///C:/Users/ada/notes.txt");
        assert_eq!(opened["app_display_name"], "Notepad++");
        assert_eq!(opened["time_zone"], "America/New_York");
        assert_eq!(opened["payload"], payload);
        assert_eq!(opened["start_time"], 1_709_288_400_000i64);
        assert_eq!(opened["end_time"], 1_709_288_430_000i64);
        assert_eq!(opened["created_in_cloud"], Value::Null);
        assert_eq!(opened["is_local_only"], false);
        assert_eq!(opened["etag"], 42);
        assert_eq!(opened["platform_device_id"], "device-1");
        assert_eq!(opened["clipboard_text"], Value::Null);
        assert_eq!(opened["operation_order"], Value::Null);

        let copied_entry = &entries[1];
        assert_eq!(copied_entry["activity_type_name"], "clipboard");
        assert_eq!(copied_entry["application"], Value::Null);
        assert_eq!(copied_entry["app_id"], "not a list");
        assert_eq!(copied_entry["payload"], "(binary, 3 bytes)");
        assert_eq!(copied_entry["display_text"], Value::Null);
        assert_eq!(copied_entry["clipboard_text"], "secret");
        assert_eq!(copied_entry["clipboard_payload"], copied);
        assert_eq!(copied_entry["end_time"], Value::Null);
        assert_eq!(copied_entry["is_local_only"], true);

        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["account"], "123");
    }

    #[test]
    fn the_clipboards_text_is_decoded_and_what_is_not_text_is_passed_over() {
        assert_eq!(base64("c2VjcmV0").unwrap(), b"secret");
        assert_eq!(base64("YQ==").unwrap(), b"a");
        assert_eq!(base64("YWI=").unwrap(), b"ab");
        assert!(base64("not base64!").is_none());
        assert_eq!(clipboard_text("[]"), None);
        assert_eq!(clipboard_text("{}"), None);
        assert_eq!(clipboard_text("junk"), None);
        assert_eq!(
            clipboard_text(r#"[{"content":"YQ=="},{"content":"YWI=","formatName":"text/plain"}]"#)
                .as_deref(),
            Some("a | ab")
        );
    }
}
