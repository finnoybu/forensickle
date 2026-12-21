//! What macOS keeps of how the Mac was used and what it stopped: the
//! earlier versions of documents, the time spent in each program, and
//! what its malware protection saw a program do.
//!
//! `document_revisions`: one entry for each earlier version of a
//! document the system has kept.
//!   generation_id, storage_id
//!   path, file_name, inode   the document the version is of
//!   last_seen                when the system last saw the document
//!   added                    when the version was kept
//!   generation_path          where the version is kept
//!   size                     of the version, in bytes
//!
//! `screen_time`: one entry for each program or site in each stretch of
//! time Screen Time counted.
//!   application, domain      the program, or the site
//!   category
//!   seconds                  the time spent in it in the stretch
//!   block_start, block_end   the stretch
//!   notifications, pickups   counted for the program in the stretch
//!   device_name, device_identifier
//!   apple_id, given_name, family_name, family_member_type
//!
//! `xprotect_events`: one entry for each thing the malware protection
//! noted a program doing.
//!   event_id
//!   time                     when, which the record keeps in UTC
//!   rule                     the rule the program broke
//!   path, signing_id, team_id, cdhash, sha256, notarized
//!                            the program
//!   responsible_path, responsible_signing_id, responsible_team_id,
//!   responsible_cdhash, responsible_sha256, responsible_notarized
//!                            the program that answers for it
//!   reported                 whether Apple was told
//!   details                  whatever else the record holds, by name

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_apple::{flag, time};
use crate::mac_contacts::unix;
use crate::mac_databases::{blank, each_database};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// A cell as it would be written down. Bytes are given in hexadecimal.
pub(crate) fn plain(cell: &Cell) -> Value {
    match cell {
        Cell::Null => Value::Null,
        Cell::Integer(number) => json!(number),
        Cell::Real(number) => json!(number),
        Cell::Text(text) => json!(text),
        Cell::Blob(bytes) => json!(bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()),
    }
}

/// A table's rows, by number, each as its columns by name.
fn table(database: &Database<'_>, name: &str) -> Result<HashMap<i64, Map<String, Value>>, String> {
    let mut rows = HashMap::new();
    if database.has_table(name) {
        database.rows(name, &mut |number, row| {
            let columns: Vec<String> = row.columns().map(str::to_string).collect();
            let kept = columns.into_iter().filter_map(|column| {
                let value = plain(row.cell(&column)?);
                Some((column, value))
            });
            rows.insert(number, kept.collect());
            Ok(())
        })?;
    }
    Ok(rows)
}

/// A value of a row another row names by its number.
fn of<'a>(
    rows: &'a HashMap<i64, Map<String, Value>>,
    row: Option<i64>,
    column: &str,
) -> Option<&'a Value> {
    rows.get(&row?)?
        .get(column)
        .filter(|value| !value.is_null())
}

const REVISION_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "generation_id",
    "storage_id",
    "path",
    "file_name",
    "inode",
    "last_seen",
    "added",
    "generation_path",
    "size",
    "error",
];

pub struct DocumentRevisions;

impl DocumentRevisions {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("generations") {
            return Err("the database has no table of versions".into());
        }
        // A document, by the number its versions are kept under.
        let mut files: HashMap<i64, Map<String, Value>> = HashMap::new();
        if database.has_table("files") {
            database.rows("files", &mut |_, row| {
                let Some(storage) = row.integer("file_storage_id") else {
                    return Ok(());
                };
                let mut file = Map::new();
                file.insert("path".into(), json!(row.string("file_path")));
                file.insert("file_name".into(), json!(row.string("file_name")));
                file.insert("inode".into(), json!(row.integer("file_inode")));
                file.insert("last_seen".into(), json!(unix(row, "file_last_seen")));
                files.insert(storage, file);
                Ok(())
            })?;
        }
        database.rows("generations", &mut |number, row| {
            let storage = row.integer("generation_storage_id");
            let mut entry = blank(source, REVISION_FIELDS);
            if let Some(file) = storage.and_then(|storage| files.get(&storage)) {
                entry.extend(file.clone());
            }
            entry.insert(
                "generation_id".into(),
                json!(row.integer("generation_id").unwrap_or(number)),
            );
            entry.insert("storage_id".into(), json!(storage));
            entry.insert("added".into(), json!(unix(row, "generation_add_time")));
            entry.insert(
                "generation_path".into(),
                json!(row.string("generation_path")),
            );
            entry.insert("size".into(), json!(row.integer("generation_size")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for DocumentRevisions {
    fn artifact_id(&self) -> &'static str {
        "document_revisions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        REVISION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, REVISION_FIELDS, Self::read)
    }
}

const SCREEN_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "application",
    "domain",
    "category",
    "seconds",
    "block_start",
    "block_end",
    "notifications",
    "pickups",
    "device_name",
    "device_identifier",
    "apple_id",
    "given_name",
    "family_name",
    "family_member_type",
    "error",
];

pub struct ScreenTime;

impl ScreenTime {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZUSAGETIMEDITEM") {
            return Err("the database has no table of time spent".into());
        }
        let categories = table(database, "ZUSAGECATEGORY")?;
        let usages = table(database, "ZUSAGE")?;
        let devices = table(database, "ZCOREDEVICE")?;
        let users = table(database, "ZCOREUSER")?;
        // A stretch of time: its start and end, and whose it is.
        let mut blocks: HashMap<i64, (Option<i64>, Option<i64>, Option<i64>)> = HashMap::new();
        if database.has_table("ZUSAGEBLOCK") {
            database.rows("ZUSAGEBLOCK", &mut |number, row| {
                blocks.insert(
                    number,
                    (
                        time(row, "ZSTARTDATE"),
                        time(row, "ZLASTEVENTDATE"),
                        row.integer("ZUSAGE"),
                    ),
                );
                Ok(())
            })?;
        }
        // What was counted for a program in a stretch.
        let mut counted: HashMap<(i64, String), (Option<i64>, Option<i64>)> = HashMap::new();
        if database.has_table("ZUSAGECOUNTEDITEM") {
            database.rows("ZUSAGECOUNTEDITEM", &mut |_, row| {
                if let (Some(block), Some(bundle)) =
                    (row.integer("ZBLOCK"), row.string("ZBUNDLEIDENTIFIER"))
                {
                    counted.insert(
                        (block, bundle),
                        (
                            row.integer("ZNUMBEROFNOTIFICATIONS"),
                            row.integer("ZNUMBEROFPICKUPS"),
                        ),
                    );
                }
                Ok(())
            })?;
        }
        database.rows("ZUSAGETIMEDITEM", &mut |_, row| {
            let category = row.integer("ZCATEGORY");
            let block = of(&categories, category, "ZBLOCK").and_then(Value::as_i64);
            let (start, end, usage) = block
                .and_then(|block| blocks.get(&block))
                .copied()
                .unwrap_or_default();
            let device = of(&usages, usage, "ZDEVICE").and_then(Value::as_i64);
            let user = of(&usages, usage, "ZUSER").and_then(Value::as_i64);
            let bundle = row.string("ZBUNDLEIDENTIFIER");
            let counts = block
                .zip(bundle.clone())
                .and_then(|key| counted.get(&key))
                .copied()
                .unwrap_or_default();
            let mut entry = blank(source, SCREEN_FIELDS);
            entry.insert("application".into(), json!(bundle));
            entry.insert("domain".into(), json!(row.string("ZDOMAIN")));
            entry.insert(
                "category".into(),
                json!(of(&categories, category, "ZIDENTIFIER")),
            );
            entry.insert("seconds".into(), json!(row.integer("ZTOTALTIMEINSECONDS")));
            entry.insert("block_start".into(), json!(start));
            entry.insert("block_end".into(), json!(end));
            entry.insert("notifications".into(), json!(counts.0));
            entry.insert("pickups".into(), json!(counts.1));
            entry.insert("device_name".into(), json!(of(&devices, device, "ZNAME")));
            entry.insert(
                "device_identifier".into(),
                json!(of(&devices, device, "ZIDENTIFIER")),
            );
            entry.insert("apple_id".into(), json!(of(&users, user, "ZAPPLEID")));
            entry.insert("given_name".into(), json!(of(&users, user, "ZGIVENNAME")));
            entry.insert("family_name".into(), json!(of(&users, user, "ZFAMILYNAME")));
            entry.insert(
                "family_member_type".into(),
                json!(of(&users, user, "ZFAMILYMEMBERTYPE")),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for ScreenTime {
    fn artifact_id(&self) -> &'static str {
        "screen_time"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        SCREEN_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, SCREEN_FIELDS, Self::read)
    }
}

const EVENT_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "event_id",
    "time",
    "rule",
    "path",
    "signing_id",
    "team_id",
    "cdhash",
    "sha256",
    "notarized",
    "responsible_path",
    "responsible_signing_id",
    "responsible_team_id",
    "responsible_cdhash",
    "responsible_sha256",
    "responsible_notarized",
    "reported",
    "details",
    "error",
];

/// The columns of an event that are given as fields of their own.
const EVENT_COLUMNS: [(&str, &str); 11] = [
    ("violated_rule", "rule"),
    ("exec_path", "path"),
    ("exec_signing_id", "signing_id"),
    ("exec_team_id", "team_id"),
    ("exec_cdhash", "cdhash"),
    ("exec_sha256", "sha256"),
    ("responsible_path", "responsible_path"),
    ("responsible_signing_id", "responsible_signing_id"),
    ("responsible_team_id", "responsible_team_id"),
    ("responsible_cdhash", "responsible_cdhash"),
    ("responsible_sha256", "responsible_sha256"),
];

const EVENT_FLAGS: [(&str, &str); 3] = [
    ("exec_is_notarized", "notarized"),
    ("responsible_is_notarized", "responsible_notarized"),
    ("reported", "reported"),
];

/// A date and time written as `2026-01-02 03:04:05`, in UTC, as
/// milliseconds since 1970.
fn written(text: &str) -> Option<i64> {
    let mut parts = text
        .split(['-', ' ', ':', 'T'])
        .map(|part| part.trim_end_matches('Z').parse::<i64>());
    let mut next = || parts.next()?.ok();
    let (year, month, day, hour, minute, second) =
        (next()?, next()?, next()?, next()?, next()?, next()?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // The days from 1970 to the date, by the count of days in whole
    // spans of four hundred years.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1000)
}

/// A time as the protection writes it: text in UTC, or seconds since
/// 1970 or since 2001, whichever the number is nearer to. Text that is
/// not a date is given as it is.
fn event_time(row: &Row<'_>) -> Option<Value> {
    match row.cell("dt")? {
        Cell::Text(text) => Some(written(text).map_or(json!(text), |time| json!(time))),
        Cell::Null | Cell::Blob(_) => None,
        _ if row
            .integer("dt")
            .is_some_and(|seconds| seconds > 1_200_000_000) =>
        {
            unix(row, "dt").map(|time| json!(time))
        }
        _ => time(row, "dt").map(|time| json!(time)),
    }
}

pub struct XprotectEvents;

impl XprotectEvents {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("events") {
            return Err("the database has no table of events".into());
        }
        database.rows("events", &mut |number, row| {
            let mut entry = blank(source, EVENT_FIELDS);
            entry.insert("event_id".into(), json!(number));
            for (column, field) in EVENT_COLUMNS {
                if let Some(cell) = row.cell(column) {
                    entry.insert(field.into(), plain(cell));
                }
            }
            for (column, field) in EVENT_FLAGS {
                entry.insert(field.into(), json!(flag(row, column)));
            }
            entry.insert("time".into(), json!(event_time(row)));
            let known = |column: &str| {
                column == "dt"
                    || column == "id"
                    || EVENT_COLUMNS
                        .iter()
                        .chain(&EVENT_FLAGS)
                        .any(|(name, _)| *name == column)
            };
            let columns: Vec<String> = row
                .columns()
                .filter(|column| !known(column))
                .map(str::to_string)
                .collect();
            let details: Map<String, Value> = columns
                .into_iter()
                .filter_map(|column| Some((column.clone(), plain(row.cell(&column)?))))
                .filter(|(_, value)| !value.is_null())
                .collect();
            entry.insert(
                "details".into(),
                json!((!details.is_empty()).then_some(details)),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for XprotectEvents {
    fn artifact_id(&self) -> &'static str {
        "xprotect_events"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        EVENT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, EVENT_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn a_kept_version_is_given_with_the_document_it_is_of() {
        let n = V::Null;
        let raw = database(&[
            (
                "files",
                "CREATE TABLE files (file_row_id INTEGER PRIMARY KEY, file_name TEXT, file_path TEXT, file_inode INTEGER, file_last_seen INTEGER, file_storage_id INTEGER)",
                vec![(1, vec![n.clone(), t("plan.txt"), t("/Users/ada/Documents/plan.txt"), V::Integer(4242), V::Integer(1_700_000_500), V::Integer(7)])],
            ),
            (
                "generations",
                "CREATE TABLE generations (generation_id INTEGER PRIMARY KEY, generation_storage_id INTEGER, generation_path TEXT, generation_add_time INTEGER, generation_size INTEGER)",
                vec![
                    (30, vec![n.clone(), V::Integer(7), t("PerUID/501/1/com.apple.documentVersions/A-1.txt"), V::Integer(1_700_000_000), V::Integer(2048)]),
                    (31, vec![n.clone(), V::Integer(9), t("PerUID/501/2/com.apple.documentVersions/B-1.txt"), V::Integer(1_700_000_100), n.clone()]),
                ],
            ),
        ]);
        let path = "/System/Volumes/Data/.DocumentRevisions-V100/db-V1/db.sqlite";
        let entries = DocumentRevisions
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("document_revisions", DocumentRevisions.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (
                &first["generation_id"],
                &first["storage_id"],
                &first["size"]
            ),
            (&json!(30), &json!(7), &json!(2048))
        );
        assert_eq!(
            (&first["path"], &first["file_name"], &first["inode"]),
            (
                &json!("/Users/ada/Documents/plan.txt"),
                &json!("plan.txt"),
                &json!(4242)
            )
        );
        assert_eq!(
            (&first["added"], &first["last_seen"]),
            (&json!(1_700_000_000_000i64), &json!(1_700_000_500_000i64))
        );
        assert_eq!(
            first["generation_path"],
            json!("PerUID/501/1/com.apple.documentVersions/A-1.txt")
        );
        assert_eq!(
            (
                &entries[1]["path"],
                &entries[1]["storage_id"],
                &entries[1]["size"]
            ),
            (&Value::Null, &json!(9), &Value::Null)
        );
    }

    #[test]
    fn time_in_a_program_is_given_with_the_stretch_and_whose_it_was() {
        let n = V::Null;
        let raw = database(&[
            ("ZCOREUSER", "CREATE TABLE ZCOREUSER (Z_PK INTEGER PRIMARY KEY, ZAPPLEID VARCHAR, ZGIVENNAME VARCHAR, ZFAMILYNAME VARCHAR, ZFAMILYMEMBERTYPE VARCHAR)", vec![(1, vec![n.clone(), t("ada@example.com"), t("Ada"), t("Byron"), t("Adult")])]),
            ("ZCOREDEVICE", "CREATE TABLE ZCOREDEVICE (Z_PK INTEGER PRIMARY KEY, ZNAME VARCHAR, ZIDENTIFIER VARCHAR)", vec![(2, vec![n.clone(), t("Ada's Mac"), t("D-1")])]),
            ("ZUSAGE", "CREATE TABLE ZUSAGE (Z_PK INTEGER PRIMARY KEY, ZDEVICE INTEGER, ZUSER INTEGER)", vec![(3, vec![n.clone(), V::Integer(2), V::Integer(1)])]),
            ("ZUSAGEBLOCK", "CREATE TABLE ZUSAGEBLOCK (Z_PK INTEGER PRIMARY KEY, ZUSAGE INTEGER, ZSTARTDATE TIMESTAMP, ZLASTEVENTDATE TIMESTAMP)", vec![(4, vec![n.clone(), V::Integer(3), V::Real(700_000_000.0), V::Real(700_003_600.0)])]),
            ("ZUSAGECATEGORY", "CREATE TABLE ZUSAGECATEGORY (Z_PK INTEGER PRIMARY KEY, ZBLOCK INTEGER, ZIDENTIFIER VARCHAR)", vec![(5, vec![n.clone(), V::Integer(4), t("DH1003")])]),
            ("ZUSAGECOUNTEDITEM", "CREATE TABLE ZUSAGECOUNTEDITEM (Z_PK INTEGER PRIMARY KEY, ZBLOCK INTEGER, ZNUMBEROFNOTIFICATIONS INTEGER, ZNUMBEROFPICKUPS INTEGER, ZBUNDLEIDENTIFIER VARCHAR)", vec![(6, vec![n.clone(), V::Integer(4), V::Integer(12), V::Integer(3), t("org.example.chat")])]),
            (
                "ZUSAGETIMEDITEM",
                "CREATE TABLE ZUSAGETIMEDITEM (Z_PK INTEGER PRIMARY KEY, ZCATEGORY INTEGER, ZTOTALTIMEINSECONDS INTEGER, ZBUNDLEIDENTIFIER VARCHAR, ZDOMAIN VARCHAR)",
                vec![
                    (7, vec![n.clone(), V::Integer(5), V::Integer(900), t("org.example.chat"), n.clone()]),
                    (8, vec![n.clone(), V::Integer(99), V::Integer(60), n.clone(), t("example.com")]),
                ],
            ),
        ]);
        let path = "/private/var/folders/ab/cdef/0/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite";
        let entries = ScreenTime
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("screen_time", ScreenTime.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["application"], &first["seconds"], &first["category"]),
            (&json!("org.example.chat"), &json!(900), &json!("DH1003"))
        );
        assert_eq!(
            (&first["block_start"], &first["block_end"]),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(mac_time(700_003_600.0))
            )
        );
        assert_eq!(
            (&first["notifications"], &first["pickups"]),
            (&json!(12), &json!(3))
        );
        assert_eq!(
            (
                &first["device_name"],
                &first["device_identifier"],
                &first["apple_id"]
            ),
            (
                &json!("Ada's Mac"),
                &json!("D-1"),
                &json!("ada@example.com")
            )
        );
        assert_eq!(
            (
                &first["given_name"],
                &first["family_name"],
                &first["family_member_type"]
            ),
            (&json!("Ada"), &json!("Byron"), &json!("Adult"))
        );
        let site = &entries[1];
        assert_eq!(
            (
                &site["domain"],
                &site["application"],
                &site["block_start"],
                &site["device_name"]
            ),
            (
                &json!("example.com"),
                &Value::Null,
                &Value::Null,
                &Value::Null
            )
        );
    }

    #[test]
    fn what_the_protection_saw_is_given_with_the_program_and_the_rule() {
        let n = V::Null;
        let raw = database(&[(
            "events",
            "CREATE TABLE events (id INTEGER PRIMARY KEY, violated_rule TEXT, exec_path TEXT, exec_cdhash TEXT, exec_signing_id TEXT, exec_team_id TEXT, exec_sha256 TEXT, exec_is_notarized INTEGER, responsible_path TEXT, responsible_is_notarized INTEGER, reported INTEGER, profile_hash TEXT, dt TEXT)",
            vec![
                (1, vec![n.clone(), t("BastionRule-2"), t("/Users/ada/Downloads/tool"), t("abc123"), t("org.example.tool"), t("TEAM1"), t("ff00"), V::Integer(0), t("/Applications/Terminal.app"), V::Integer(1), V::Integer(1), t("p-1"), t("2026-01-02 03:04:05")]),
                (2, vec![n.clone(), t("BastionRule-5"), n.clone(), n.clone(), n.clone(), n.clone(), n.clone(), n.clone(), n.clone(), n.clone(), V::Integer(0), n.clone(), n.clone()]),
            ],
        )]);
        let entries = XprotectEvents
            .parse(&[SourceFile::from_bytes(
                "/private/var/protected/xprotect/XPdb",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("xprotect_events", XprotectEvents.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["event_id"], &first["rule"], &first["path"]),
            (
                &json!(1),
                &json!("BastionRule-2"),
                &json!("/Users/ada/Downloads/tool")
            )
        );
        assert_eq!(
            (
                &first["signing_id"],
                &first["team_id"],
                &first["cdhash"],
                &first["sha256"]
            ),
            (
                &json!("org.example.tool"),
                &json!("TEAM1"),
                &json!("abc123"),
                &json!("ff00")
            )
        );
        assert_eq!(
            (
                &first["notarized"],
                &first["responsible_notarized"],
                &first["reported"]
            ),
            (&json!(false), &json!(true), &json!(true))
        );
        assert_eq!(
            (&first["responsible_path"], &first["time"]),
            (
                &json!("/Applications/Terminal.app"),
                &json!(1_767_323_045_000i64)
            )
        );
        assert_eq!(
            (
                written("1970-01-01 00:00:00"),
                written("2000-02-29 12:00:00"),
                written("soon")
            ),
            (Some(0), Some(951_825_600_000), None)
        );
        assert_eq!(first["details"], json!({ "profile_hash": "p-1" }));
        let bare = &entries[1];
        assert_eq!(
            (
                &bare["rule"],
                &bare["path"],
                &bare["time"],
                &bare["details"]
            ),
            (
                &json!("BastionRule-5"),
                &Value::Null,
                &Value::Null,
                &Value::Null
            )
        );
    }
}
