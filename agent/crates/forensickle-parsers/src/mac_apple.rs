//! What macOS and Apple's own applications keep of a person's day: the
//! notifications shown, the notes written, and how much each program
//! sent and received.
//!
//! `notifications`: one entry for each notification Notification Center
//! still holds.
//!   record_id, bundle_identifier
//!   delivered, requested  when it was shown, and when it was asked for
//!   presented             whether it was put on the screen
//!   title, subtitle, body what it said
//!   identifier, category  the application's own names for it
//!
//! `notes`: one entry for each note in Notes.
//!   note_id, identifier
//!   title, snippet        its first line, and the line shown under it
//!   folder, account       where it is filed
//!   created, modified
//!   deleted               true for one in Recently Deleted
//!   locked                true for one kept under a password, whose
//!                         text is encrypted and is not given
//!   pinned
//!   text                  what was written, without its formatting
//!
//! `network_usage`: one entry for each count the system keeps of a
//! program's traffic.
//!   process_name, bundle_name
//!   first_seen, last_seen when the program was first and last noted
//!   counted_at            when this count was last added to
//!   wifi_in, wifi_out, wired_in, wired_out, cellular_in, cellular_out
//!                         bytes received and sent, by kind of network
//! A program noted with no count has an entry with the counts empty.

use std::collections::HashMap;
use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::leveldb::varint;
use crate::mac_databases::{blank, each_database};
use crate::plist::{self, mac_time, Plist};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// A number a database keeps as a whole number or with a fraction.
fn number(cell: Option<&Cell>) -> Option<f64> {
    match cell? {
        Cell::Real(number) => Some(*number),
        Cell::Integer(number) => Some(*number as f64),
        _ => None,
    }
}

/// A time kept as seconds since the start of 2001. Zero is no time.
pub(crate) fn time(row: &Row<'_>, column: &str) -> Option<i64> {
    number(row.cell(column))
        .filter(|seconds| *seconds != 0.0)
        .and_then(mac_time)
}

/// The first of `columns` the row has a time under. Versions of an
/// application move a value from one numbered column to another.
fn first_time(row: &Row<'_>, columns: &[&str]) -> Option<i64> {
    columns.iter().find_map(|column| time(row, column))
}

pub(crate) fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|flag| flag != 0)
}

const NOTIFICATION_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record_id",
    "bundle_identifier",
    "delivered",
    "requested",
    "presented",
    "title",
    "subtitle",
    "body",
    "identifier",
    "category",
    "error",
];

pub struct Notifications;

impl Notifications {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("record") {
            return Err("the database has no table of notifications".into());
        }
        let mut apps: HashMap<i64, String> = HashMap::new();
        if database.has_table("app") {
            database.rows("app", &mut |number, row| {
                let id = row.integer("app_id").unwrap_or(number);
                apps.extend(row.string("identifier").map(|name| (id, name)));
                Ok(())
            })?;
        }
        database.rows("record", &mut |number, row| {
            let mut entry = blank(source, NOTIFICATION_FIELDS);
            let said = row.blob("data").map(plist::read);
            let mut bundle = row
                .integer("app_id")
                .and_then(|app| apps.get(&app))
                .cloned();
            match &said {
                Some(Ok(top)) => {
                    let request = top.get("req");
                    let text = |key: &str| {
                        json!(request
                            .and_then(|request| request.get(key))
                            .and_then(Plist::text))
                    };
                    entry.insert("title".into(), text("titl"));
                    entry.insert("subtitle".into(), text("subt"));
                    entry.insert("body".into(), text("body"));
                    entry.insert("identifier".into(), text("iden"));
                    entry.insert("category".into(), text("cate"));
                    bundle =
                        bundle.or_else(|| top.get("app").and_then(Plist::text).map(str::to_string));
                }
                Some(Err(why)) => {
                    entry.insert(
                        "error".into(),
                        json!(format!("what it said could not be read: {why}")),
                    );
                }
                None => {}
            }
            entry.insert(
                "record_id".into(),
                json!(row.integer("rec_id").unwrap_or(number)),
            );
            entry.insert("bundle_identifier".into(), json!(bundle));
            entry.insert("delivered".into(), json!(time(row, "delivered_date")));
            entry.insert("requested".into(), json!(time(row, "request_date")));
            entry.insert("presented".into(), json!(flag(row, "presented")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for Notifications {
    fn artifact_id(&self) -> &'static str {
        "notifications"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        NOTIFICATION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, NOTIFICATION_FIELDS, Self::read)
    }
}

/// The bytes of the first field of a number in a protobuf message that
/// holds bytes. Fields of other kinds are stepped over.
fn field(message: &[u8], wanted: u64) -> Option<&[u8]> {
    let mut at = 0;
    while at < message.len() {
        let key = varint(message, &mut at)?;
        match key & 7 {
            0 => {
                varint(message, &mut at)?;
            }
            1 => at = at.checked_add(8)?,
            5 => at = at.checked_add(4)?,
            2 => {
                let length = usize::try_from(varint(message, &mut at)?).ok()?;
                let bytes = message.get(at..at.checked_add(length)?)?;
                if key >> 3 == wanted {
                    return Some(bytes);
                }
                at += length;
            }
            _ => return None,
        }
    }
    None
}

/// The text of a note: its data is packed with gzip, and inside is a
/// document that holds a note that holds the text.
fn note_text(packed: &[u8]) -> Option<String> {
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(packed)
        .take(64 * 1024 * 1024)
        .read_to_end(&mut data)
        .ok()?;
    let text = field(field(field(&data, 2)?, 3)?, 2)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

const NOTE_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "note_id",
    "identifier",
    "title",
    "snippet",
    "folder",
    "account",
    "created",
    "modified",
    "deleted",
    "locked",
    "pinned",
    "text",
    "error",
];

pub struct Notes;

impl Notes {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        const OBJECTS: &str = "ZICCLOUDSYNCINGOBJECT";
        if !database.has_table(OBJECTS) {
            return Err("the database has no table of notes".into());
        }
        // Notes, folders and accounts are rows of one table; a folder's
        // name and an account's are read first, by row.
        let mut folders: HashMap<i64, String> = HashMap::new();
        let mut accounts: HashMap<i64, String> = HashMap::new();
        database.rows(OBJECTS, &mut |number, row| {
            folders.extend(row.string("ZTITLE2").map(|name| (number, name)));
            accounts.extend(row.string("ZNAME").map(|name| (number, name)));
            Ok(())
        })?;
        let mut texts: HashMap<i64, Option<String>> = HashMap::new();
        if database.has_table("ZICNOTEDATA") {
            database.rows("ZICNOTEDATA", &mut |number, row| {
                texts.insert(number, row.blob("ZDATA").and_then(note_text));
                Ok(())
            })?;
        }
        database.rows(OBJECTS, &mut |number, row| {
            // A note is the row that has data of its own.
            let Some(data) = row.integer("ZNOTEDATA") else {
                return Ok(());
            };
            let account = [
                "ZACCOUNT7",
                "ZACCOUNT4",
                "ZACCOUNT3",
                "ZACCOUNT2",
                "ZACCOUNT",
            ]
            .iter()
            .find_map(|column| row.integer(column))
            .and_then(|account| accounts.get(&account));
            let mut entry = blank(source, NOTE_FIELDS);
            entry.insert("note_id".into(), json!(number));
            entry.insert("identifier".into(), json!(row.string("ZIDENTIFIER")));
            entry.insert("title".into(), json!(row.string("ZTITLE1")));
            entry.insert("snippet".into(), json!(row.string("ZSNIPPET")));
            entry.insert(
                "folder".into(),
                json!(row
                    .integer("ZFOLDER")
                    .and_then(|folder| folders.get(&folder))),
            );
            entry.insert("account".into(), json!(account));
            entry.insert(
                "created".into(),
                json!(first_time(
                    row,
                    &["ZCREATIONDATE3", "ZCREATIONDATE1", "ZCREATIONDATE"]
                )),
            );
            entry.insert(
                "modified".into(),
                json!(first_time(
                    row,
                    &["ZMODIFICATIONDATE1", "ZMODIFICATIONDATE"]
                )),
            );
            entry.insert("deleted".into(), json!(flag(row, "ZMARKEDFORDELETION")));
            entry.insert("locked".into(), json!(flag(row, "ZISPASSWORDPROTECTED")));
            entry.insert("pinned".into(), json!(flag(row, "ZISPINNED")));
            entry.insert("text".into(), json!(texts.get(&data).cloned().flatten()));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for Notes {
    fn artifact_id(&self) -> &'static str {
        "notes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        NOTE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, NOTE_FIELDS, Self::read)
    }
}

const USAGE_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "process_name",
    "bundle_name",
    "first_seen",
    "last_seen",
    "counted_at",
    "wifi_in",
    "wifi_out",
    "wired_in",
    "wired_out",
    "cellular_in",
    "cellular_out",
    "error",
];

const COUNTS: [(&str, &str); 6] = [
    ("ZWIFIIN", "wifi_in"),
    ("ZWIFIOUT", "wifi_out"),
    ("ZWIREDIN", "wired_in"),
    ("ZWIREDOUT", "wired_out"),
    ("ZWWANIN", "cellular_in"),
    ("ZWWANOUT", "cellular_out"),
];

pub struct NetworkUsage;

impl NetworkUsage {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZPROCESS") {
            return Err("the database has no table of programs".into());
        }
        // Each program, with whether a count has been given for it.
        let mut programs: HashMap<i64, (serde_json::Map<String, Value>, bool)> = HashMap::new();
        let mut order = Vec::new();
        database.rows("ZPROCESS", &mut |number, row| {
            let mut entry = blank(source, USAGE_FIELDS);
            entry.insert("process_name".into(), json!(row.string("ZPROCNAME")));
            entry.insert("bundle_name".into(), json!(row.string("ZBUNDLENAME")));
            entry.insert("first_seen".into(), json!(time(row, "ZFIRSTTIMESTAMP")));
            entry.insert("last_seen".into(), json!(time(row, "ZTIMESTAMP")));
            programs.insert(number, (entry, false));
            order.push(number);
            Ok(())
        })?;
        if database.has_table("ZLIVEUSAGE") {
            database.rows("ZLIVEUSAGE", &mut |_, row| {
                let program = row
                    .integer("ZHASPROCESS")
                    .and_then(|program| programs.get_mut(&program));
                let mut entry = match program {
                    Some((entry, counted)) => {
                        *counted = true;
                        entry.clone()
                    }
                    None => blank(source, USAGE_FIELDS),
                };
                entry.insert("counted_at".into(), json!(time(row, "ZTIMESTAMP")));
                for (column, name) in COUNTS {
                    entry.insert(
                        name.into(),
                        json!(number(row.cell(column)).map(|bytes| bytes as i64)),
                    );
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        for program in order {
            if let Some((entry, false)) = programs.remove(&program) {
                entries.push(Value::Object(entry));
            }
        }
        Ok(())
    }
}

impl Parser for NetworkUsage {
    fn artifact_id(&self) -> &'static str {
        "network_usage"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        USAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, USAGE_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;
    use std::io::Write;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn a_notification_says_which_program_showed_what_and_when() {
        let said = binary(&dict(&[
            ("app", text("org.example.mail")),
            (
                "req",
                dict(&[
                    ("titl", text("Grace")),
                    ("subt", text("Plans")),
                    ("body", text("See you at ten")),
                    ("iden", text("N-1")),
                    ("cate", text("message")),
                ]),
            ),
        ]));
        let raw = database(&[
            ("app", "CREATE TABLE app (app_id INTEGER PRIMARY KEY, identifier VARCHAR, badge INTEGER)", vec![(4, vec![V::Null, t("org.example.mail"), V::Null])]),
            (
                "record",
                "CREATE TABLE record (rec_id INTEGER PRIMARY KEY, app_id INTEGER, uuid BLOB, data BLOB, request_date REAL, delivered_date REAL, presented Bool, style INTEGER)",
                vec![
                    (9, vec![V::Null, V::Integer(4), V::Null, V::Blob(said), V::Real(700_000_000.0), V::Real(700_000_001.5), V::Integer(1), V::Integer(1)]),
                    (10, vec![V::Null, V::Integer(5), V::Null, V::Blob(b"x".to_vec()), V::Null, V::Real(700_000_100.0), V::Integer(0), V::Integer(1)]),
                ],
            ),
        ]);
        let path = "/Users/ada/Library/Group Containers/group.com.apple.usernoted/db2/db";
        let entries = Notifications
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("notifications", Notifications.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["record_id"], &first["bundle_identifier"]),
            (&json!(9), &json!("org.example.mail"))
        );
        assert_eq!(
            (&first["title"], &first["subtitle"], &first["body"]),
            (&json!("Grace"), &json!("Plans"), &json!("See you at ten"))
        );
        assert_eq!(
            (&first["identifier"], &first["category"]),
            (&json!("N-1"), &json!("message"))
        );
        assert_eq!(first["delivered"], json!(mac_time(700_000_001.5)));
        assert_eq!(
            (&first["requested"], &first["presented"]),
            (&json!(mac_time(700_000_000.0)), &json!(true))
        );
        assert_eq!(first["username"], "ada");
        let second = &entries[1];
        assert_eq!(
            (&second["bundle_identifier"], &second["presented"]),
            (&Value::Null, &json!(false))
        );
        assert!(second["error"].is_string() && second["delivered"].is_number());
    }

    /// A field of a protobuf message that holds bytes.
    fn packed(number: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![number << 3 | 2];
        out.extend(crate::leveldb::made_up::varint(bytes.len() as u64));
        out.extend(bytes);
        out
    }

    /// A note's data as Notes keeps it.
    fn note_data(text: &str) -> Vec<u8> {
        let mut note = vec![0x08, 0x00];
        note.extend(packed(2, text.as_bytes()));
        note.extend(packed(5, b"formatting"));
        let mut document = vec![0x08, 0x00, 0x10, 0x00];
        document.extend(packed(3, &note));
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&packed(2, &document)).unwrap();
        gzip.finish().unwrap()
    }

    #[test]
    fn the_text_of_a_note_is_taken_out_of_its_packing() {
        let long = "word ".repeat(100);
        assert_eq!(
            note_text(&note_data("Buy milk\nand bread")).as_deref(),
            Some("Buy milk\nand bread")
        );
        assert_eq!(note_text(&note_data(&long)), Some(long));
        assert_eq!(note_text(b"not gzip"), None);
        assert_eq!(field(&[0x12, 0x05, 1], 2), None);
    }

    #[test]
    fn a_note_is_given_with_where_it_is_filed_and_what_it_says() {
        let table = "CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, ZNOTEDATA INTEGER, ZFOLDER INTEGER, ZACCOUNT7 INTEGER, ZMARKEDFORDELETION INTEGER, ZISPASSWORDPROTECTED INTEGER, ZISPINNED INTEGER, ZCREATIONDATE3 TIMESTAMP, ZMODIFICATIONDATE1 TIMESTAMP, ZTITLE1 VARCHAR, ZTITLE2 VARCHAR, ZSNIPPET VARCHAR, ZNAME VARCHAR, ZIDENTIFIER VARCHAR)";
        let n = V::Null;
        let raw = database(&[
            (
                "ZICCLOUDSYNCINGOBJECT",
                table,
                vec![
                    (
                        1,
                        vec![
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            t("iCloud"),
                            t("A-1"),
                        ],
                    ),
                    (
                        2,
                        vec![
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            t("Plans"),
                            n.clone(),
                            n.clone(),
                            t("F-1"),
                        ],
                    ),
                    (
                        3,
                        vec![
                            n.clone(),
                            V::Integer(20),
                            V::Integer(2),
                            V::Integer(1),
                            V::Integer(0),
                            V::Integer(0),
                            V::Integer(1),
                            V::Real(700_000_000.0),
                            V::Real(700_000_500.0),
                            t("Shopping"),
                            n.clone(),
                            t("and bread"),
                            n.clone(),
                            t("N-1"),
                        ],
                    ),
                    (
                        4,
                        vec![
                            n.clone(),
                            V::Integer(21),
                            V::Integer(2),
                            V::Integer(1),
                            V::Integer(1),
                            V::Integer(1),
                            V::Integer(0),
                            V::Real(700_001_000.0),
                            V::Real(700_001_000.0),
                            t("Secret"),
                            n.clone(),
                            n.clone(),
                            n.clone(),
                            t("N-2"),
                        ],
                    ),
                ],
            ),
            (
                "ZICNOTEDATA",
                "CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZNOTE INTEGER, ZDATA BLOB)",
                vec![
                    (
                        20,
                        vec![
                            V::Null,
                            V::Integer(3),
                            V::Blob(note_data("Shopping\nand bread")),
                        ],
                    ),
                    (21, vec![V::Null, V::Integer(4), V::Blob(vec![9; 40])]),
                ],
            ),
        ]);
        let path = "/Users/ada/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite";
        let entries = Notes.parse(&[SourceFile::from_bytes(path, raw)]).unwrap();
        crate::assert_declared_fields("notes", Notes.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let note = &entries[0];
        assert_eq!(
            (&note["note_id"], &note["title"], &note["snippet"]),
            (&json!(3), &json!("Shopping"), &json!("and bread"))
        );
        assert_eq!(
            (&note["folder"], &note["account"]),
            (&json!("Plans"), &json!("iCloud"))
        );
        assert_eq!(
            (&note["created"], &note["modified"]),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(mac_time(700_000_500.0))
            )
        );
        assert_eq!(
            (&note["deleted"], &note["locked"], &note["pinned"]),
            (&json!(false), &json!(false), &json!(true))
        );
        assert_eq!(
            (&note["text"], &note["identifier"]),
            (&json!("Shopping\nand bread"), &json!("N-1"))
        );
        let locked = &entries[1];
        assert_eq!(
            (&locked["locked"], &locked["deleted"], &locked["text"]),
            (&json!(true), &json!(true), &Value::Null)
        );
    }

    #[test]
    fn each_count_of_a_programs_traffic_is_an_entry_and_so_is_a_program_with_none() {
        let raw = database(&[
            (
                "ZPROCESS",
                "CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZFIRSTTIMESTAMP TIMESTAMP, ZTIMESTAMP TIMESTAMP, ZBUNDLENAME VARCHAR, ZPROCNAME VARCHAR)",
                vec![
                    (1, vec![V::Null, V::Real(700_000_000.0), V::Real(700_009_000.0), t("org.example.sync"), t("sync")]),
                    (2, vec![V::Null, V::Real(700_000_100.0), V::Real(700_000_100.0), V::Null, t("quiet")]),
                ],
            ),
            (
                "ZLIVEUSAGE",
                "CREATE TABLE ZLIVEUSAGE (Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZTIMESTAMP TIMESTAMP, ZWIFIIN FLOAT, ZWIFIOUT FLOAT, ZWIREDIN FLOAT, ZWIREDOUT FLOAT, ZWWANIN FLOAT, ZWWANOUT FLOAT)",
                vec![(1, vec![V::Null, V::Integer(1), V::Real(700_008_000.0), V::Real(1024.0), V::Real(4096.0), V::Integer(0), V::Integer(0), V::Null, V::Null])],
            ),
        ]);
        let entries = NetworkUsage
            .parse(&[SourceFile::from_bytes(
                "/private/var/networkd/db/netusage.sqlite",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("network_usage", NetworkUsage.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let counted = &entries[0];
        assert_eq!(
            (&counted["process_name"], &counted["bundle_name"]),
            (&json!("sync"), &json!("org.example.sync"))
        );
        assert_eq!(
            (
                &counted["wifi_in"],
                &counted["wifi_out"],
                &counted["wired_in"]
            ),
            (&json!(1024), &json!(4096), &json!(0))
        );
        assert_eq!(
            (&counted["cellular_in"], &counted["counted_at"]),
            (&Value::Null, &json!(mac_time(700_008_000.0)))
        );
        assert_eq!(
            (&counted["first_seen"], &counted["last_seen"]),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(mac_time(700_009_000.0))
            )
        );
        let quiet = &entries[1];
        assert_eq!(
            (
                &quiet["process_name"],
                &quiet["wifi_in"],
                &quiet["counted_at"]
            ),
            (&json!("quiet"), &Value::Null, &Value::Null)
        );
    }

    /// Reads databases copied out of a collection, from the folder
    /// `FS_APPLE` names, and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_APPLE") else {
            return;
        };
        let read = |name: &str| -> Vec<SourceFile> {
            ["", "-wal"]
                .iter()
                .filter_map(|end| {
                    let path = format!("{folder}/{name}{end}");
                    Some(SourceFile::from_bytes(
                        path.clone(),
                        std::fs::read(path).ok()?,
                    ))
                })
                .collect()
        };
        let show = |name: &str, entries: Vec<Value>, fields: &[&str]| {
            let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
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
                "{name}: {} entries, {failed} with an error, {}",
                entries.len(),
                filled.join(", ")
            );
        };
        show(
            "notifications",
            Notifications.parse(&read("db")).unwrap(),
            &["bundle_identifier", "delivered", "title", "body"],
        );
        show(
            "notes",
            Notes.parse(&read("NoteStore.sqlite")).unwrap(),
            &["title", "folder", "account", "created", "modified", "text"],
        );
        show(
            "network_usage",
            NetworkUsage.parse(&read("netusage.sqlite")).unwrap(),
            &[
                "process_name",
                "bundle_name",
                "first_seen",
                "counted_at",
                "wifi_in",
                "wired_in",
            ],
        );
    }
}
