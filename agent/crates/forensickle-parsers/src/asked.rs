//! Files a profile asks for by pattern, read with a reader for their
//! kind: a property list, a SQLite database, or lines of text.
//!
//! A profile may name files of its own beside the artifacts it selects
//! (see `plan.rs`); each becomes an artifact of its own, and these are
//! the parsers it is read with. They know nothing of what the file
//! means, so they give what it holds as it is: every key of a property
//! list, every row of every table of a database, every line of a text.
//!
//! `asked_plist`: one entry for each file.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!   values               the whole list, as JSON
//!   keys                 how many keys its top level has
//!   error
//!
//! `asked_sqlite`: one entry for each row of each table, to a ceiling.
//!   source, username, user_sid
//!   table, row_id
//!   values               the row's columns, by name
//!   error
//!
//! `asked_text`: one entry for each line, to a ceiling.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!   line                 the line's number, from 1
//!   text                 the line, without its line break
//!   error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::{blank, each_database};
use crate::mac_startup::{begin, failed, text_of};
use crate::mac_usage::plain;
use crate::plist;
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

const PLIST_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "values",
    "keys",
    "error",
];

const SQLITE_FIELDS: &[&str] = &[
    "source", "username", "user_sid", "table", "row_id", "values", "error",
];

const TEXT_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "line",
    "text",
    "error",
];

/// The most rows given of one database, and lines of one text: a file
/// asked for by pattern is not known in advance, and may be anything.
pub const MOST_ROWS: usize = 500_000;
pub const MOST_LINES: usize = 500_000;

const EVERYWHERE: &[Platform] = &[Platform::Windows, Platform::Macos, Platform::Linux];

pub struct AskedPlist;

impl Parser for AskedPlist {
    fn artifact_id(&self) -> &'static str {
        "asked_plist"
    }

    fn platforms(&self) -> &'static [Platform] {
        EVERYWHERE
    }

    fn fields(&self) -> &'static [&'static str] {
        PLIST_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match plist::read(&bytes_of(source)?) {
                Ok(list) => {
                    let mut entry = begin(source, PLIST_FIELDS);
                    entry.insert("keys".into(), json!(list.pairs().len()));
                    entry.insert("values".into(), list.to_json());
                    entries.push(Value::Object(entry));
                }
                Err(why) => entries.push(failed(source, PLIST_FIELDS, why)),
            }
        }
        Ok(entries)
    }
}

pub struct AskedSqlite;

impl AskedSqlite {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let tables = database.table_names();
        if tables.is_empty() {
            return Err("the database has no tables".into());
        }
        let mut given = 0usize;
        for table in tables {
            if given >= MOST_ROWS {
                break;
            }
            database.rows(&table, &mut |number, row| {
                if given >= MOST_ROWS {
                    return Ok(());
                }
                given += 1;
                let mut entry = blank(source, SQLITE_FIELDS);
                entry.insert("table".into(), json!(table));
                entry.insert("row_id".into(), json!(number));
                let values: Map<String, Value> = row
                    .columns()
                    .map(|column| {
                        let value = row.cell(column).map(plain).unwrap_or(Value::Null);
                        (column.to_string(), value)
                    })
                    .collect();
                entry.insert("values".into(), Value::Object(values));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        if given >= MOST_ROWS {
            let mut entry = blank(source, SQLITE_FIELDS);
            entry.insert(
                "error".into(),
                json!(format!(
                    "stopped at {MOST_ROWS} rows; the rest of the database is not given"
                )),
            );
            entries.push(Value::Object(entry));
        }
        Ok(())
    }
}

impl Parser for AskedSqlite {
    fn artifact_id(&self) -> &'static str {
        "asked_sqlite"
    }

    fn platforms(&self) -> &'static [Platform] {
        EVERYWHERE
    }

    fn fields(&self) -> &'static [&'static str] {
        SQLITE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, SQLITE_FIELDS, Self::read)
    }
}

pub struct AskedText;

impl Parser for AskedText {
    fn artifact_id(&self) -> &'static str {
        "asked_text"
    }

    fn platforms(&self) -> &'static [Platform] {
        EVERYWHERE
    }

    fn fields(&self) -> &'static [&'static str] {
        TEXT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            let mut given = 0usize;
            for (index, line) in text.lines().enumerate() {
                if given >= MOST_LINES {
                    entries.push(failed(
                        source,
                        TEXT_FIELDS,
                        format!("stopped at {MOST_LINES} lines; the rest of the file is not given"),
                    ));
                    break;
                }
                given += 1;
                let mut entry = begin(source, TEXT_FIELDS);
                entry.insert("line".into(), json!(index + 1));
                entry.insert("text".into(), json!(line));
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
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    #[test]
    fn a_list_a_database_and_a_text_are_given_as_they_are() {
        let list = binary(&dict(&[
            ("mode", text("quiet")),
            ("count", crate::plist::Plist::Integer(3)),
        ]));
        let lists = AskedPlist
            .parse(&[
                SourceFile::from_bytes("/Users/ada/Library/Preferences/org.example.plist", list),
                SourceFile::from_bytes("/Users/ada/Library/Preferences/bad.plist", b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("asked_plist", AskedPlist.fields(), &lists);
        assert_eq!(lists[0]["values"], json!({"mode": "quiet", "count": 3}));
        assert_eq!(
            (&lists[0]["keys"], &lists[0]["username"]),
            (&json!(2), &json!("ada"))
        );
        assert!(lists[1]["error"].is_string());

        let raw = database(&[
            (
                "notes",
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, size REAL)",
                vec![
                    (1, vec![V::Null, V::Text("Plans".into()), V::Real(1.5)]),
                    (2, vec![V::Null, V::Null, V::Integer(7)]),
                ],
            ),
            (
                "tags",
                "CREATE TABLE tags (name TEXT)",
                vec![(1, vec![V::Text("work".into())])],
            ),
        ]);
        let rows = AskedSqlite
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/App/notes.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("asked_sqlite", AskedSqlite.fields(), &rows);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            (&rows[0]["table"], &rows[0]["row_id"]),
            (&json!("notes"), &json!(1))
        );
        assert_eq!(rows[0]["values"]["title"], "Plans");
        assert_eq!(rows[1]["values"]["title"], Value::Null);
        assert_eq!(rows[2]["table"], "tags");

        let lines = AskedText
            .parse(&[SourceFile::from_bytes(
                "/home/ada/.config/app.conf",
                b"a = 1\n\nb = 2\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("asked_text", AskedText.fields(), &lines);
        assert_eq!(lines.len(), 3);
        assert_eq!(
            (&lines[2]["line"], &lines[2]["text"]),
            (&json!(3), &json!("b = 2"))
        );
    }
}
