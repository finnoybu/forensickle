//! The WinINet cache database: what Internet Explorer, and everything
//! else that goes to the web through Windows' own library, visited,
//! downloaded and kept.
//!
//! Each account has one ESE database, `WebCacheV01.dat`. It belonged to
//! Internet Explorer and the first Edge, and outlived both: Edge's
//! Internet Explorer mode, programs that show pages with the old engine,
//! and parts of Windows still write to it. On Windows 10 and before it
//! also notes files opened through Explorer, as `file:///` addresses in
//! the history, which is why it is still worth reading on a machine where
//! nobody ever opened Internet Explorer.
//!
//! The database has a table of containers (`History`, `Content`,
//! `Cookies`, `iedownload` and more, some once for each day or week of
//! history) and a table of entries for each container. Every entry of
//! every container is an entry here.
//!
//! Entry fields:
//!   source, username, user_sid   the database, and whose profile it is in
//!   database_state    `clean`, or `dirty` if the database was copied while
//!                     Windows had changes still in its log files
//!   container_id, container, directory
//!                     the container the entry is in: its number, its name
//!                     and the folder its files are kept in
//!   entry_id          the entry's number in the container
//!   url               the address as stored: history entries begin
//!                     `Visited: ` and the account's name
//!   location          the address alone, where the stored one has more
//!   file_name         the cached file, in the container's folder
//!   file_size         its size in bytes
//!   access_count      how many times the entry was used
//!   accessed, modified, created, expires, synced
//!                     the entry's times, UTC epoch ms; what `modified`
//!                     means is the container's business (for the cache,
//!                     the server's date for the page)
//!   response_headers  what the server sent with the page, where kept
//!   error             why a database or a table could not be read
//!
//! No other tool was at hand to compare this with when it was written; it
//! follows the database's own column names.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ese::{Database, Row};
use crate::hive::filetime_ms;
use crate::psreadline::username_from_path;
use crate::srum::each_database;
use crate::{ParseError, Parser, SourceFile};

pub struct IeHistory;

const FIELDS: [&str; 20] = [
    "source",
    "username",
    "user_sid",
    "database_state",
    "container_id",
    "container",
    "directory",
    "entry_id",
    "url",
    "location",
    "file_name",
    "file_size",
    "access_count",
    "accessed",
    "modified",
    "created",
    "expires",
    "synced",
    "response_headers",
    "error",
];

const TIMES: [(&str, &str); 5] = [
    ("accessed", "AccessedTime"),
    ("modified", "ModifiedTime"),
    ("created", "CreationTime"),
    ("expires", "ExpiryTime"),
    ("synced", "SyncTime"),
];

fn blank(source: &SourceFile, state: Option<&str>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("database_state".into(), json!(state));
    entry
}

/// Text, whether the column holds it as text or as bytes.
fn text(row: &Row<'_, '_>, column: &str) -> Option<String> {
    let text = match row.text(column) {
        Some(text) => text,
        None => {
            let bytes = row.binary(column)?;
            // Two bytes to a character if every other byte is zero.
            let wide = bytes.len() >= 2
                && bytes.len().is_multiple_of(2)
                && bytes.chunks_exact(2).all(|pair| pair[1] == 0);
            if wide {
                bytes.chunks_exact(2).map(|pair| pair[0] as char).collect()
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        }
    };
    let text = text.trim_matches('\0').trim_end().to_string();
    (!text.is_empty()).then_some(text)
}

/// The address in a history entry, which is stored as `Visited: ` (or the
/// days it covers between colons), the account's name, `@`, the address.
fn location(url: &str) -> Option<&str> {
    let (before, after) = url.split_once('@')?;
    let marked = before.starts_with("Visited: ") || before.starts_with(':');
    // An address of its own has its scheme before any `@`.
    (marked && !before.contains("://") && !after.is_empty()).then_some(after)
}

fn read(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let state = Some(if database.dirty() { "dirty" } else { "clean" });
    let mut containers = Vec::new();
    database.rows("Containers", &mut |row| {
        if let Some(id) = row.integer("ContainerId") {
            containers.push((id, text(row, "Name"), text(row, "Directory")));
        }
        Ok(())
    })?;
    for (id, name, directory) in containers {
        let table = format!("Container_{id}");
        if !database.has_table(&table) {
            continue;
        }
        let start = |entry: &mut Map<String, Value>| {
            entry.insert("container_id".into(), json!(id));
            entry.insert("container".into(), json!(name));
            entry.insert("directory".into(), json!(directory));
        };
        let outcome = database.rows(&table, &mut |row| {
            let mut entry = blank(source, state);
            start(&mut entry);
            entry.insert("entry_id".into(), json!(row.integer("EntryId")));
            let url = text(row, "Url");
            entry.insert("location".into(), json!(url.as_deref().and_then(location)));
            entry.insert("url".into(), json!(url));
            entry.insert("file_name".into(), json!(text(row, "Filename")));
            entry.insert("file_size".into(), json!(row.integer("FileSize")));
            entry.insert("access_count".into(), json!(row.integer("AccessCount")));
            for (field, column) in TIMES {
                let time = row
                    .integer(column)
                    // Windows writes the largest number there is for "never".
                    .filter(|ticks| *ticks > 0 && *ticks < i64::MAX)
                    .map(|ticks| filetime_ms(ticks as u64));
                entry.insert(field.into(), json!(time));
            }
            entry.insert(
                "response_headers".into(),
                json!(text(row, "ResponseHeaders")),
            );
            entries.push(Value::Object(entry));
            Ok(())
        });
        // A table that stops being readable part way keeps what was read,
        // and says where it stopped.
        if let Err(reason) = outcome {
            let mut entry = blank(source, state);
            start(&mut entry);
            entry.insert("error".into(), json!(reason));
            entries.push(Value::Object(entry));
        }
    }
    Ok(())
}

impl Parser for IeHistory {
    fn artifact_id(&self) -> &'static str {
        "ie_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(
            &sources.iter().collect::<Vec<_>>(),
            read,
            |source, reason| {
                let mut entry = blank(source, None);
                entry.insert("error".into(), json!(reason));
                Value::Object(entry)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::build::{database, tagged, wide, ColumnOf, TableOf};
    use crate::ese::kind;

    /// 2024-03-01 00:00:00 UTC, as 100 ns since 1601 and as epoch ms.
    const MARCH: i64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn long(value: i64) -> Option<Vec<u8>> {
        Some(value.to_le_bytes().to_vec())
    }

    fn entries_of() -> Vec<ColumnOf> {
        vec![
            (1, "EntryId", kind::LONG_LONG, 8),
            (2, "FileSize", kind::LONG_LONG, 8),
            (3, "AccessCount", kind::LONG, 4),
            (4, "AccessedTime", kind::LONG_LONG, 8),
            (5, "ModifiedTime", kind::LONG_LONG, 8),
            (6, "ExpiryTime", kind::LONG_LONG, 8),
            (128, "Filename", kind::TEXT, 0),
            (256, "Url", kind::LONG_TEXT, 0),
            (257, "ResponseHeaders", 11, 0),
        ]
    }

    fn webcache() -> SourceFile {
        let container = |id: i64, name: &str, directory: &str| {
            vec![long(id), Some(wide(name)), Some(wide(directory))]
        };
        let tables = [
            TableOf {
                name: "Containers",
                columns: vec![
                    (1, "ContainerId", kind::LONG_LONG, 8),
                    (128, "Name", kind::TEXT, 0),
                    (129, "Directory", kind::TEXT, 0),
                ],
                rows: vec![
                    container(
                        1,
                        "History\0",
                        r"C:\Users\ada\AppData\Local\Microsoft\Windows\History\History.IE5\",
                    ),
                    container(
                        2,
                        "Content",
                        r"C:\Users\ada\AppData\Local\Microsoft\Windows\INetCache\IE\",
                    ),
                    // A container whose table is not there.
                    container(
                        3,
                        "Cookies",
                        r"C:\Users\ada\AppData\Local\Microsoft\Windows\INetCookies\",
                    ),
                ],
            },
            TableOf {
                name: "Container_1",
                columns: entries_of(),
                rows: vec![vec![
                    long(7),
                    long(0),
                    Some(4i32.to_le_bytes().to_vec()),
                    long(MARCH),
                    long(0),
                    long(i64::MAX),
                    None,
                    tagged(
                        0,
                        &wide("Visited: ada@file:///C:/Users/ada/Documents/plan.docx"),
                    ),
                ]],
            },
            TableOf {
                name: "Container_2",
                columns: entries_of(),
                rows: vec![vec![
                    long(1),
                    long(2048),
                    Some(1i32.to_le_bytes().to_vec()),
                    long(MARCH),
                    long(MARCH),
                    long(MARCH),
                    Some(wide("logo[1].png")),
                    tagged(0, &wide("https://user@example.com/logo.png")),
                    tagged(0, b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\0"),
                ]],
            },
        ];
        let mut source = SourceFile::from_bytes(
            r"C:\Users\ada\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat",
            database(&tables, &[], true),
        );
        source.user_sid = Some("S-1-5-21-1-2-3-1001".to_string());
        source
    }

    #[test]
    fn every_entry_of_every_container_is_reported_with_its_container() {
        let entries = IeHistory.parse(&[webcache()]).unwrap();
        assert_eq!(entries.len(), 2);
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        for entry in &entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, declared);
        }
        let visit = &entries[0];
        assert_eq!(visit["username"], "ada");
        assert_eq!(visit["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(visit["database_state"], "dirty");
        assert_eq!(visit["container_id"], 1);
        assert_eq!(visit["container"], "History");
        assert_eq!(visit["entry_id"], 7);
        assert_eq!(
            visit["url"],
            "Visited: ada@file:///C:/Users/ada/Documents/plan.docx"
        );
        assert_eq!(
            visit["location"],
            "file:///C:/Users/ada/Documents/plan.docx"
        );
        assert_eq!(visit["access_count"], 4);
        assert_eq!(visit["accessed"], MARCH_MS);
        // No time, and the time that means never.
        assert_eq!(visit["modified"], Value::Null);
        assert_eq!(visit["expires"], Value::Null);
        assert_eq!(visit["file_name"], Value::Null);

        let cached = &entries[1];
        assert_eq!(cached["container"], "Content");
        assert_eq!(
            cached["directory"],
            r"C:\Users\ada\AppData\Local\Microsoft\Windows\INetCache\IE\"
        );
        // An address with a name in it is not a history entry.
        assert_eq!(cached["url"], "https://user@example.com/logo.png");
        assert_eq!(cached["location"], Value::Null);
        assert_eq!(cached["file_name"], "logo[1].png");
        assert_eq!(cached["file_size"], 2048);
        assert_eq!(cached["expires"], MARCH_MS);
        assert_eq!(
            cached["response_headers"],
            "HTTP/1.1 200 OK\r\nContent-Type: image/png"
        );
    }

    #[test]
    fn a_file_that_is_no_database_is_reported_and_not_fatal() {
        let junk = SourceFile::from_bytes(
            r"C:\Users\bob\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat",
            b"junk".to_vec(),
        );
        let entries = IeHistory.parse(&[junk, webcache()]).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["username"], "bob");
        assert_eq!(
            location(":2024030120240302: ada@https://example.com/"),
            Some("https://example.com/")
        );
        assert_eq!(location("https://example.com/"), None);
    }
}
