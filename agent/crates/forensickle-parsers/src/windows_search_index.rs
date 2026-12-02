//! The Windows Search index: every item Windows has indexed, with what it
//! knew of each.
//!
//! So that searching is quick, Windows keeps a database of the files in
//! each account's folders, of mail, of pages visited in its own browsers
//! and of what was done in programs that report it. For each item it has
//! the path, the dates, the size, the owner and often the start of the
//! text. An item stays until the indexer next goes over the place it was,
//! so the index can describe files that are gone, and it holds the start
//! of documents whose content is nowhere else on the disk in the clear.
//!
//! Through Windows 10 the index is an ESE database, `Windows.edb`, with a
//! table (`SystemIndex_PropertyStore`) that has a row for each item and a
//! column for each property. Windows 11 keeps it in a SQLite database,
//! `Windows.db`, with a row for each property of each item. Both are read
//! here, and give the same entries.
//!
//! One entry for each item. Entry fields:
//!   source           the database
//!   format           `ese` or `sqlite`
//!   database_state   for an ESE database, `clean`, or `dirty` if it was
//!                    copied while Windows had changes still in its logs
//!   work_id          the item's number in the index
//!   record           `internet` (a page: it has an address that begins
//!                    `http`), `activity` (something done in a program),
//!                    or `item` (a file, a folder, a message, anything
//!                    else)
//!   item_type        what kind of thing: a file's extension, `Directory`,
//!                    `ActivityHistoryItem` and so on
//!   item_name, item_path, item_url
//!                    its name, its path as shown, and its address in the
//!                    index (`file:C:/...`, `mapi://...`)
//!   size             in bytes
//!   created, modified, accessed
//!                    the item's own times
//!   gathered         when the indexer last read the item
//!   item_date        the date Windows shows for the item
//!   file_owner       the account that owns the file
//!   computer_name    the machine the item is on
//!   title            a page's or a document's title
//!   summary          the start of the item's text
//!   target_url       where a page or a shortcut leads
//!   date_visited     when a page was visited
//!   activity_start, activity_end, activity_app_id, activity_app_name,
//!   activity_text, activity_uri
//!                    for something done in a program: when, in which
//!                    program, and what the program called it
//!   properties       every other property the item has, by its name,
//!                    times written out in UTC
//!   error            why a database could not be read
//! Times are UTC epoch ms.
//!
//! An index has an entry for every indexed file, so the entries are given
//! one at a time and not held together.

use std::collections::HashMap;

use forensickle_core::time::utc_iso;
use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ese::{Database as Ese, Value as Stored};
use crate::hive::filetime_ms;
use crate::sqlite::{Database as Sqlite, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

pub struct WindowsSearchIndex;

const FIELDS: [&str; 29] = [
    "source",
    "format",
    "database_state",
    "work_id",
    "record",
    "item_type",
    "item_name",
    "item_path",
    "item_url",
    "size",
    "created",
    "modified",
    "accessed",
    "gathered",
    "item_date",
    "file_owner",
    "computer_name",
    "title",
    "summary",
    "target_url",
    "date_visited",
    "activity_start",
    "activity_end",
    "activity_app_id",
    "activity_app_name",
    "activity_text",
    "activity_uri",
    "properties",
    "error",
];

/// The properties that have a field of their own.
const NAMED: [(&str, &str); 22] = [
    ("System.ItemType", "item_type"),
    ("System.ItemNameDisplay", "item_name"),
    ("System.ItemPathDisplay", "item_path"),
    ("System.ItemUrl", "item_url"),
    ("System.Size", "size"),
    ("System.DateCreated", "created"),
    ("System.DateModified", "modified"),
    ("System.DateAccessed", "accessed"),
    ("System.Search.GatherTime", "gathered"),
    ("System.ItemDate", "item_date"),
    ("System.FileOwner", "file_owner"),
    ("System.ComputerName", "computer_name"),
    ("System.Title", "title"),
    ("System.Search.AutoSummary", "summary"),
    ("System.Link.TargetUrl", "target_url"),
    ("System.Link.DateVisited", "date_visited"),
    ("System.ActivityHistory.StartTime", "activity_start"),
    ("System.ActivityHistory.EndTime", "activity_end"),
    ("System.ActivityHistory.AppId", "activity_app_id"),
    ("System.Activity.AppDisplayName", "activity_app_name"),
    ("System.Activity.DisplayText", "activity_text"),
    ("System.Activity.ContentUri", "activity_uri"),
];

/// One property's value, however the database kept it.
enum Kept {
    Number(i64),
    /// A number kept as eight bytes, which has no sign.
    Unsigned(u64),
    Real(f64),
    Text(String),
    /// A time, UTC epoch ms.
    Time(i64),
    Bytes(Vec<u8>),
}

/// True for a property that holds a time, going by its name: both
/// databases keep a time and a plain number the same way.
fn is_time(property: &str) -> bool {
    let last = property.rsplit('.').next().unwrap_or(property);
    last.contains("Date") || last.ends_with("Time")
}

/// What eight or some other number of bytes are, for a property the
/// database keeps as bytes.
fn of_bytes(property: &str, bytes: &[u8]) -> Kept {
    if let Ok(eight) = <[u8; 8]>::try_from(bytes) {
        let number = u64::from_le_bytes(eight);
        return if is_time(property) {
            // No time at all is kept as zero.
            Kept::Time(if number > 0 && number < i64::MAX as u64 {
                filetime_ms(number)
            } else {
                0
            })
        } else {
            Kept::Unsigned(number)
        };
    }
    // Text two bytes to a character, where that is what it plainly is:
    // more than a couple of ordinary characters and nothing else.
    if bytes.len() >= 6 && bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let plain = |unit: &u16| matches!(*unit, 0x20..=0x7E | 9 | 10 | 13);
        if units.iter().all(plain) {
            return Kept::Text(String::from_utf16_lossy(&units));
        }
    }
    Kept::Bytes(bytes.to_vec())
}

/// An item being put together from its properties.
struct Item<'s> {
    source: &'s SourceFile,
    format: &'static str,
    state: Option<&'static str>,
    work_id: i64,
    entry: Map<String, Value>,
    other: Map<String, Value>,
}

impl<'s> Item<'s> {
    fn new(
        source: &'s SourceFile,
        format: &'static str,
        state: Option<&'static str>,
        work_id: i64,
    ) -> Self {
        Item {
            source,
            format,
            state,
            work_id,
            entry: Map::new(),
            other: Map::new(),
        }
    }

    fn add(&mut self, property: &str, value: Kept) {
        if let Some((_, field)) = NAMED.iter().find(|(name, _)| *name == property) {
            let value = match value {
                Kept::Number(number) => json!(number),
                Kept::Unsigned(number) => json!(number),
                Kept::Real(number) => json!(number),
                Kept::Text(text) => json!(text),
                Kept::Time(0) => Value::Null,
                Kept::Time(time) => json!(time),
                Kept::Bytes(bytes) => json!(hex(&bytes)),
            };
            self.entry.insert(field.to_string(), value);
            return;
        }
        let written = match value {
            Kept::Number(number) => json!(number),
            Kept::Unsigned(number) => json!(number),
            Kept::Real(number) => json!(number),
            Kept::Text(text) => json!(text),
            Kept::Time(0) => return,
            Kept::Time(time) => json!(utc_iso(time)),
            Kept::Bytes(bytes) => json!(hex(&bytes)),
        };
        self.other.insert(property.to_string(), written);
    }

    fn finish(mut self) -> Value {
        let mut entry = blank(self.source, self.format, self.state);
        entry.insert("work_id".into(), json!(self.work_id));
        let text = |entry: &Map<String, Value>, field: &str| {
            entry.get(field).and_then(Value::as_str).map(str::to_string)
        };
        let record = if text(&self.entry, "target_url").is_some_and(|url| url.starts_with("http")) {
            "internet"
        } else if text(&self.entry, "item_type").as_deref() == Some("ActivityHistoryItem") {
            "activity"
        } else {
            "item"
        };
        entry.insert("record".into(), json!(record));
        entry.append(&mut self.entry);
        if !self.other.is_empty() {
            entry.insert("properties".into(), Value::Object(self.other));
        }
        Value::Object(entry)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn blank(source: &SourceFile, format: &str, state: Option<&str>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("format".into(), json!(format));
    entry.insert("database_state".into(), json!(state));
    entry
}

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// What went wrong: the database could not be read (said in an entry), or
/// the entries could not be taken (which ends the parse).
enum Stopped {
    Unreadable(String),
    Refused(ParseError),
}

impl From<String> for Stopped {
    fn from(reason: String) -> Self {
        Stopped::Unreadable(reason)
    }
}

fn read_ese(source: &SourceFile, sink: &mut Sink<'_>) -> Result<u64, Stopped> {
    let file = source.open().map_err(|e| e.to_string())?;
    let database = Ese::open(file)?;
    let state = Some(if database.dirty() { "dirty" } else { "clean" });
    let table = "SystemIndex_PropertyStore";
    if !database.has_table(table) {
        return Err(format!("the database has no table {table}").into());
    }
    let mut count = 0u64;
    let mut refused = None;
    let outcome = database.rows(table, &mut |row| {
        let mut item = Item::new(source, "ese", state, row.integer("WorkID").unwrap_or(0));
        for (column, _) in row.column_names() {
            // A column is named with a number, a dash, and the property
            // with underscores where it has dots.
            let Some((_, property)) = column.split_once('-') else {
                continue;
            };
            let property = property.replace('_', ".");
            let kept = match row.value(column) {
                Some(Stored::Integer(number)) => Kept::Number(number),
                Some(Stored::Real(number)) => Kept::Real(number),
                Some(Stored::Text(text)) => Kept::Text(text),
                Some(Stored::Binary(bytes)) => of_bytes(&property, &bytes),
                None => continue,
            };
            item.add(&property, kept);
        }
        count += 1;
        sink(item.finish()).map_err(|e| {
            refused = Some(e);
            "the entries could not be taken".to_string()
        })
    });
    if let Some(e) = refused {
        return Err(Stopped::Refused(e));
    }
    outcome?;
    Ok(count)
}

fn read_sqlite(
    source: &SourceFile,
    wal: Option<Vec<u8>>,
    sink: &mut Sink<'_>,
) -> Result<u64, Stopped> {
    let file = source.open().map_err(|e| e.to_string())?;
    let database = Sqlite::open(file, wal)?;
    // Each property has a number; the rows name properties by it.
    let mut properties: HashMap<i64, String> = HashMap::new();
    database.rows(
        "SystemIndex_1_PropertyStore_Metadata",
        &mut |number, row| {
            if let Some(name) = row.text("Name") {
                properties.insert(row.integer("Id").unwrap_or(number), name);
            }
            Ok(())
        },
    )?;
    let mut count = 0u64;
    let mut refused = None;
    let mut current: Option<Item<'_>> = None;
    let mut give = |item: Item<'_>, count: &mut u64| {
        *count += 1;
        sink(item.finish()).map_err(|e| {
            refused = Some(e);
            "the entries could not be taken".to_string()
        })
    };
    // The rows are in order of item, so an item is whole when the next
    // begins.
    let outcome = database.rows("SystemIndex_1_PropertyStore", &mut |_, row| {
        let (Some(work_id), Some(column)) = (row.integer("WorkId"), row.integer("ColumnId")) else {
            return Ok(());
        };
        if current.as_ref().is_some_and(|item| item.work_id != work_id) {
            if let Some(item) = current.take() {
                give(item, &mut count)?;
            }
        }
        let item = current.get_or_insert_with(|| Item::new(source, "sqlite", None, work_id));
        let property = match properties.get(&column) {
            Some(name) => name.clone(),
            None => format!("property {column}"),
        };
        let kept = match row.cell("Value") {
            Some(Cell::Integer(number)) => Kept::Number(*number),
            Some(Cell::Real(number)) => Kept::Real(*number),
            Some(Cell::Text(text)) => Kept::Text(text.clone()),
            Some(Cell::Blob(bytes)) => of_bytes(&property, bytes),
            _ => return Ok(()),
        };
        item.add(&property, kept);
        Ok(())
    });
    if outcome.is_ok() {
        if let Some(item) = current.take() {
            let _ = give(item, &mut count);
        }
    }
    if let Some(e) = refused {
        return Err(Stopped::Refused(e));
    }
    outcome?;
    Ok(count)
}

impl Parser for WindowsSearchIndex {
    fn artifact_id(&self) -> &'static str {
        "windows_search_index"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        let lower = |source: &SourceFile| source.original_path.to_ascii_lowercase();
        let is_log = |source: &SourceFile| {
            let path = lower(source);
            path.ends_with("-wal") || path.ends_with("-shm")
        };
        let mut items = 0u64;
        for source in sources.iter().filter(|source| !is_log(source)) {
            let sqlite = lower(source).ends_with(".db");
            let read = if sqlite {
                let wal_path = format!("{}-wal", source.original_path);
                let wal = sources
                    .iter()
                    .find(|s| s.original_path.eq_ignore_ascii_case(&wal_path))
                    .map(crate::lnk::bytes_of)
                    .transpose()?;
                read_sqlite(source, wal, sink)
            } else {
                read_ese(source, sink)
            };
            match read {
                Ok(count) => items += count,
                Err(Stopped::Refused(e)) => return Err(e),
                // What was read before a database stopped being readable
                // has been given; why it stopped is an entry too.
                Err(Stopped::Unreadable(reason)) => {
                    let mut entry = blank(source, if sqlite { "sqlite" } else { "ese" }, None);
                    entry.insert("error".into(), json!(reason));
                    sink(Value::Object(entry))?;
                }
            }
        }
        Ok(json!({ "items": items }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::build::{database as ese_database, tagged, wide, TableOf};
    use crate::ese::kind;
    use crate::sqlite::build::database as sqlite_database;

    /// 2024-03-01 00:00:00 UTC, as 100 ns since 1601 and as epoch ms.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    const EDB: &str = r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb";
    const DB: &str = r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db";

    fn edb() -> SourceFile {
        let time = MARCH.to_le_bytes();
        let tables = [TableOf {
            name: "SystemIndex_PropertyStore",
            columns: vec![
                (1, "WorkID", kind::LONG, 4),
                (2, "14F-System_FileAttributes", kind::LONG, 4),
                (256, "4447-System_ItemPathDisplay", kind::LONG_TEXT, 0),
                (257, "4450-System_ItemType", kind::LONG_TEXT, 0),
                (258, "13F-System_Size", 11, 0),
                (259, "15F-System_DateModified", 11, 0),
                (260, "16F-System_DateCreated", 11, 0),
                (261, "4625-System_Search_AutoSummary", kind::LONG_TEXT, 0),
                (262, "4456-System_Kind", 11, 0),
                (263, "0F-InvertedOnlyMD5", 11, 0),
                (264, "4568-System_Link_TargetUrl", kind::LONG_TEXT, 0),
            ],
            rows: vec![
                vec![
                    Some(7i32.to_le_bytes().to_vec()),
                    Some(32i32.to_le_bytes().to_vec()),
                    tagged(0, &wide(r"C:\Users\ada\Documents\plan.docx")),
                    tagged(0, &wide(".docx")),
                    tagged(0, &4096u64.to_le_bytes()),
                    tagged(0, &time),
                    // No time at all.
                    tagged(0, &0u64.to_le_bytes()),
                    tagged(0, &wide("The plan, as agreed on Tuesday")),
                    tagged(0, &wide("document")),
                    tagged(0, &[0xAB, 0xCD, 0xEF, 0x01]),
                ],
                vec![
                    Some(8i32.to_le_bytes().to_vec()),
                    None,
                    None,
                    tagged(0, &wide(".url")),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    tagged(0, &wide("https://example.com/")),
                ],
            ],
        }];
        SourceFile::from_bytes(EDB, ese_database(&tables, &[], true))
    }

    fn db() -> SourceFile {
        let property = |id: i64, name: &str| {
            (
                id,
                vec![
                    Cell::Null,
                    Cell::Text(name.into()),
                    Cell::Text(name.into()),
                    Cell::Integer(0),
                    Cell::Integer(0),
                    Cell::Integer(11),
                ],
            )
        };
        let value = |item: i64, column: i64, value: Cell| {
            (0, vec![Cell::Integer(item), Cell::Integer(column), value])
        };
        SourceFile::from_bytes(
            DB,
            sqlite_database(&[
                (
                    "SystemIndex_1_PropertyStore_Metadata",
                    "CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, \
                     UniqueKey TEXT NOT NULL UNIQUE, Name TEXT NOT NULL, PropertyId INTEGER NOT NULL, \
                     VariantType INTEGER NOT NULL, StorageType INTEGER NOT NULL)",
                    vec![
                        property(1, "System.ItemPathDisplay"),
                        property(2, "System.ItemType"),
                        property(3, "System.Size"),
                        property(4, "System.DateModified"),
                        property(5, "System.FileAttributes"),
                        property(6, "System.ActivityHistory.StartTime"),
                        property(7, "System.Activity.DisplayText"),
                    ],
                ),
                (
                    "SystemIndex_1_PropertyStore",
                    "CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER NOT NULL, ColumnId INTEGER \
                     NOT NULL, Value BLOB NOT NULL, PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID",
                    vec![
                        value(7, 1, Cell::Text(r"C:\Users\ada\Documents\plan.docx".into())),
                        value(7, 2, Cell::Text(".docx".into())),
                        value(7, 3, Cell::Blob(4096u64.to_le_bytes().to_vec())),
                        value(7, 4, Cell::Blob(MARCH.to_le_bytes().to_vec())),
                        value(7, 5, Cell::Integer(32)),
                        // A property the list of them does not have.
                        value(7, 99, Cell::Integer(1)),
                        value(9, 2, Cell::Text("ActivityHistoryItem".into())),
                        value(9, 6, Cell::Blob(MARCH.to_le_bytes().to_vec())),
                        value(9, 7, Cell::Text("plan.docx".into())),
                    ],
                ),
            ]),
        )
    }

    fn fields_of(entry: &Value) -> Vec<&str> {
        let mut fields: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        fields
    }

    #[test]
    fn both_kinds_of_index_give_an_entry_for_each_item() {
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        let from_ese = WindowsSearchIndex.parse(&[edb()]).unwrap();
        let from_sqlite = WindowsSearchIndex.parse(&[db()]).unwrap();
        assert_eq!((from_ese.len(), from_sqlite.len()), (2, 2));
        for entry in from_ese.iter().chain(&from_sqlite) {
            assert_eq!(fields_of(entry), declared);
            assert_eq!(entry["error"], Value::Null);
        }
        for (entry, format, state) in [
            (&from_ese[0], "ese", json!("dirty")),
            (&from_sqlite[0], "sqlite", Value::Null),
        ] {
            assert_eq!(entry["format"], format);
            assert_eq!(entry["database_state"], state);
            assert_eq!(entry["work_id"], 7);
            assert_eq!(entry["record"], "item");
            assert_eq!(entry["item_path"], r"C:\Users\ada\Documents\plan.docx");
            assert_eq!(entry["item_type"], ".docx");
            assert_eq!(entry["size"], 4096);
            assert_eq!(entry["modified"], MARCH_MS);
            assert_eq!(entry["created"], Value::Null);
            assert_eq!(entry["properties"]["System.FileAttributes"], 32);
        }
        assert_eq!(from_ese[0]["source"], EDB);
        assert_eq!(from_ese[0]["summary"], "The plan, as agreed on Tuesday");
        // Text kept as bytes is text; bytes that are not text are hex.
        assert_eq!(from_ese[0]["properties"]["System.Kind"], "document");
        assert_eq!(from_ese[0]["properties"]["InvertedOnlyMD5"], "abcdef01");
        assert_eq!(from_ese[1]["record"], "internet");
        assert_eq!(from_ese[1]["target_url"], "https://example.com/");
        assert_eq!(from_ese[1]["properties"], Value::Null);

        assert_eq!(from_sqlite[0]["source"], DB);
        assert_eq!(from_sqlite[0]["properties"]["property 99"], 1);
        let activity = &from_sqlite[1];
        assert_eq!(activity["work_id"], 9);
        assert_eq!(activity["record"], "activity");
        assert_eq!(activity["activity_start"], MARCH_MS);
        assert_eq!(activity["activity_text"], "plan.docx");
    }

    #[test]
    fn entries_are_given_one_at_a_time_and_counted() {
        let mut given = 0;
        let summary = WindowsSearchIndex
            .parse_each(&[edb(), db()], &mut |_| {
                given += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(given, 4);
        assert_eq!(summary, json!({ "items": 4 }));
        assert!(WindowsSearchIndex.streamed());
        // Whoever takes the entries can stop the parse.
        let stopped = WindowsSearchIndex.parse_each(&[db()], &mut |_| {
            Err(ParseError::Malformed("full".to_string()))
        });
        assert!(stopped.is_err());
    }

    #[test]
    fn a_file_that_is_no_database_is_reported_and_not_fatal() {
        let junk = [
            SourceFile::from_bytes(EDB, b"junk".to_vec()),
            SourceFile::from_bytes(DB, b"junk".to_vec()),
            // A log with no database beside it is not a database.
            SourceFile::from_bytes(format!("{DB}-wal"), b"junk".to_vec()),
        ];
        let entries = WindowsSearchIndex.parse(&junk).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (&entries[0]["format"], &entries[1]["format"]),
            (&json!("ese"), &json!("sqlite"))
        );
        assert!(entries.iter().all(|entry| entry["error"].is_string()));
        assert!(is_time("System.Search.GatherTime") && is_time("System.DateModified"));
        assert!(!is_time("System.Size") && !is_time("System.ThumbnailCacheId"));
    }
}
