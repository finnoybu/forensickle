//! `tracker_file_index`: the index GNOME keeps of a person's files so
//! the desktop can search them, `~/.cache/tracker3/files/meta.db`. The
//! indexer (Tracker, since renamed LocalSearch) walks the home folder's
//! usual places and writes down each file's name, size and times, what
//! kind of thing it is, and for documents the words in them. It is a
//! list of what was in those folders when the indexer last looked, with
//! some of the text of each document, kept apart from the files
//! themselves.
//!
//! One entry for each file in the index, and where the index holds what
//! a file is (a document, a picture, music, a video, a program, a
//! folder), one for each of those. A folder the indexer was told to
//! watch has a row for each kind of thing it was watched for:
//!   uri             the file's address as the index writes it
//!   target_path     where that is on the machine, for a `file://`
//!                   address
//!   file_name       the file's name
//!   size            its size in bytes when it was indexed
//!   modified, accessed, created
//!                   UTC epoch ms: the file's times as the index has
//!                   them. `created` is what the index calls the
//!                   file's creation and is often its last change
//!   kind            what the index holds the file as: `Documents`,
//!                   `Pictures`, `Audio`, `Video`, `Software`, and
//!                   `FileSystem` for a folder. Empty for a file it
//!                   only lists
//!   mime_type       the file's type
//!   title           the title found in the file
//!   content_created UTC epoch ms: when the file says its content was
//!                   made
//!   text            the start of the words the indexer took from a
//!                   document, 2,000 characters at most
//!   text_length     how many characters it took in all
//!   error           what could not be read
//!
//! The index is one database whose tables are named for the group they
//! are in and what they hold. Tracker before 3.8 kept each group in a
//! database file of its own beside `meta.db`; those are not read, and a
//! `meta.db` without the tables of files says so.

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_startup::begin;
use crate::sqlite::{Row, Value as Cell};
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
    "uri",
    "target_path",
    "file_name",
    "size",
    "modified",
    "accessed",
    "created",
    "kind",
    "mime_type",
    "title",
    "content_created",
    "text",
    "text_length",
    "error",
];

/// How much of a document's words an entry carries.
const TEXT_KEPT: usize = 2000;

const FILES: &str = "nfo:FileDataObject";
const OBJECTS: &str = "nie:DataObject";
const ELEMENTS: &str = "nie:InformationElement";
const FILE_OF_ELEMENT: &str = "nie:InformationElement_nie:isStoredAs";
const ELEMENT_OF_FILE: &str = "nie:DataObject_nie:interpretedAs";

pub struct TrackerFileIndex;

/// What the index has of one file.
#[derive(Default)]
struct Indexed {
    uri: Option<String>,
    name: Option<String>,
    size: Option<i64>,
    modified: Option<i64>,
    accessed: Option<i64>,
    created: Option<i64>,
}

impl Parser for TrackerFileIndex {
    fn artifact_id(&self) -> &'static str {
        "tracker_file_index"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    /// The database is read with the files kept beside it.
    fn together(&self) -> bool {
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

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let (mut files, mut described, mut unread) = (0u64, 0u64, 0u64);
        for source in sources {
            if crate::sqlite::is_side_file(&source.original_path) {
                continue;
            }
            match index(sources, source, sink)? {
                Ok((listed, with_kind)) => {
                    files += listed;
                    described += with_kind;
                }
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(why));
                    sink(Value::Object(entry))?;
                    unread += 1;
                }
            }
        }
        Ok(json!({"files": files, "described": described, "not_read": unread}))
    }
}

/// A time the index wrote: seconds since 1970 as a number, or a date
/// and time with its zone as text. It writes both, in one column.
fn time_of(row: &Row<'_>, column: &str) -> Option<i64> {
    match row.cell(column)? {
        Cell::Integer(seconds) if *seconds > 0 => Some(seconds * 1000),
        Cell::Text(text) => crate::ai_tools::written_time(text),
        _ => None,
    }
}

/// Which group a table is in, from its name: the group's address, then
/// `_`, then what the table holds.
fn group_of<'a>(table: &'a str, holds: &str) -> Option<&'a str> {
    let group = table.strip_suffix(holds)?.strip_suffix('_')?;
    let name = group.rsplit(['#', '/']).next().unwrap_or(group);
    (!name.is_empty()).then_some(name)
}

/// True for the table of a group that holds `what`, and for the table
/// by that name alone. A table of one property of those things has the
/// property's name after it, so does not end the same way.
fn holds(table: &str, what: &str) -> bool {
    table == what
        || table
            .strip_suffix(what)
            .is_some_and(|group| group.ends_with('_'))
}

type Counted = Result<(u64, u64), String>;

/// One database's files, as entries: how many files, and how many
/// entries for what a file is.
fn index(
    sources: &[SourceFile],
    source: &SourceFile,
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<Counted, ParseError> {
    let opened = match crate::sqlite::open_beside(sources, source)? {
        Ok(opened) => opened,
        Err(why) => return Ok(Err(why)),
    };
    let tables = opened.table_names();
    let of = |what: &'static str| tables.iter().filter(move |table| holds(table, what));

    let mut files: HashMap<i64, Indexed> = HashMap::new();
    for table in of(FILES) {
        let read = opened.rows(table, &mut |id, row| {
            let file = files.entry(id).or_default();
            file.name = file.name.take().or_else(|| row.text("nfo:fileName"));
            file.size = file.size.or_else(|| row.integer("nfo:fileSize"));
            file.modified = file
                .modified
                .or_else(|| time_of(row, "nfo:fileLastModified"));
            file.accessed = file
                .accessed
                .or_else(|| time_of(row, "nfo:fileLastAccessed"));
            file.created = file.created.or_else(|| time_of(row, "nfo:fileCreated"));
            Ok(())
        });
        if let Err(why) = read {
            return Ok(Err(why));
        }
    }
    if files.is_empty() {
        return Ok(Err(
            "the database has no table of files with rows: an index written by Tracker \
             before 3.8 keeps them in database files beside this one, which are not read"
                .into(),
        ));
    }
    for table in of(OBJECTS) {
        let read = opened.rows(table, &mut |id, row| {
            if let Some(file) = files.get_mut(&id) {
                file.uri = file.uri.take().or_else(|| row.text("nie:url"));
                file.size = file.size.or_else(|| row.integer("nie:byteSize"));
            }
            Ok(())
        });
        if let Err(why) = read {
            return Ok(Err(why));
        }
    }
    // A file the tables above give no address for has one in the table
    // of everything the index names.
    if files.values().any(|file| file.uri.is_none()) && opened.has_table("Resource") {
        let read = opened.rows("Resource", &mut |id, row| {
            if let Some(file) = files.get_mut(&id).filter(|file| file.uri.is_none()) {
                file.uri = row.text("Uri");
            }
            Ok(())
        });
        if let Err(why) = read {
            return Ok(Err(why));
        }
    }

    // What a file is, is a row of its own that names the file.
    let mut file_of: HashMap<i64, i64> = HashMap::new();
    for (what, element, file) in [
        (ELEMENT_OF_FILE, "nie:interpretedAs", "ID"),
        (FILE_OF_ELEMENT, "ID", "nie:isStoredAs"),
    ] {
        for table in tables.iter().filter(|table| table.ends_with(what)) {
            let read = opened.rows(table, &mut |_, row| {
                if let (Some(element), Some(file)) = (row.integer(element), row.integer(file)) {
                    file_of.insert(element, file);
                }
                Ok(())
            });
            if let Err(why) = read {
                return Ok(Err(why));
            }
        }
    }

    let entry_of = |file: &Indexed| {
        let mut entry = begin(source, FIELDS);
        entry.insert("uri".into(), json!(file.uri));
        entry.insert(
            "target_path".into(),
            json!(file
                .uri
                .as_deref()
                .and_then(|uri| uri.strip_prefix("file://"))
                .map(crate::linux_histories::percent_decoded)),
        );
        entry.insert("file_name".into(), json!(file.name));
        entry.insert("size".into(), json!(file.size));
        entry.insert("modified".into(), json!(file.modified));
        entry.insert("accessed".into(), json!(file.accessed));
        entry.insert("created".into(), json!(file.created));
        entry
    };

    let mut stopped: Option<ParseError> = None;
    let mut described: HashSet<i64> = HashSet::new();
    let mut with_kind = 0u64;
    for table in of(ELEMENTS) {
        let kind = group_of(table, ELEMENTS);
        let read = opened.rows(table, &mut |id, row| {
            let Some((number, file)) = file_of
                .get(&id)
                .and_then(|number| Some((*number, files.get(number)?)))
            else {
                return Ok(());
            };
            let mut entry = entry_of(file);
            entry.insert("kind".into(), json!(kind));
            entry.insert("mime_type".into(), json!(row.text("nie:mimeType")));
            entry.insert("title".into(), json!(row.text("nie:title")));
            entry.insert(
                "content_created".into(),
                json!(time_of(row, "nie:contentCreated")),
            );
            if let Some(text) = row.text("nie:plainTextContent") {
                let kept: String = text.chars().take(TEXT_KEPT).collect();
                entry.insert("text_length".into(), json!(text.chars().count()));
                entry.insert("text".into(), json!(kept));
            }
            described.insert(number);
            with_kind += 1;
            sink(Value::Object(entry)).map_err(|why| {
                stopped = Some(why);
                String::from("stopped")
            })
        });
        if let Some(why) = stopped.take() {
            return Err(why);
        }
        if let Err(why) = read {
            return Ok(Err(why));
        }
    }

    // The files the index only lists, in the order it numbered them.
    let mut rest: Vec<i64> = files
        .keys()
        .filter(|number| !described.contains(number))
        .copied()
        .collect();
    rest.sort_unstable();
    for number in rest {
        sink(Value::Object(entry_of(&files[&number])))?;
    }
    Ok(Ok((files.len() as u64, with_kind)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build;

    const GROUP: &str = "http://tracker.example.org/ontology/v3/tracker#";

    fn text(value: &str) -> Cell {
        Cell::Text(value.into())
    }

    fn read(sources: Vec<SourceFile>) -> Vec<Value> {
        TrackerFileIndex.parse(&sources).unwrap()
    }

    #[test]
    fn files_with_what_the_index_holds_them_as() {
        let files = format!("{GROUP}FileSystem_nfo:FileDataObject");
        let objects = format!("{GROUP}FileSystem_nie:DataObject");
        let sources_of = format!("{GROUP}FileSystem_nie:DataObject_nie:dataSource");
        let interpreted = format!("{GROUP}Documents_nie:DataObject_nie:interpretedAs");
        let elements = format!("{GROUP}Documents_nie:InformationElement");
        let stored = format!("{GROUP}Documents_nie:InformationElement_nie:isStoredAs");
        let files_sql = format!(
            "CREATE TABLE \"{files}\" (ID INTEGER NOT NULL PRIMARY KEY, \
             \"nfo:fileLastAccessed\" INTEGER, \"nfo:fileCreated\" INTEGER, \
             \"nfo:fileSize\" INTEGER, \"nfo:fileName\" TEXT COLLATE TRACKER, \
             \"nfo:fileLastModified\" INTEGER)"
        );
        let objects_sql = format!(
            "CREATE TABLE \"{objects}\" (ID INTEGER NOT NULL PRIMARY KEY, \
             \"nie:url\" TEXT COLLATE TRACKER, \"nie:byteSize\" INTEGER)"
        );
        let sources_sql = format!(
            "CREATE TABLE \"{sources_of}\" (ID INTEGER NOT NULL, \"nie:dataSource\" INTEGER NOT NULL)"
        );
        let interpreted_sql = format!(
            "CREATE TABLE \"{interpreted}\" (ID INTEGER NOT NULL, \"nie:interpretedAs\" INTEGER NOT NULL)"
        );
        let elements_sql = format!(
            "CREATE TABLE \"{elements}\" (ID INTEGER NOT NULL PRIMARY KEY, \
             \"nie:title\" TEXT COLLATE TRACKER, \"nie:mimeType\" TEXT COLLATE TRACKER, \
             \"nie:plainTextContent\" TEXT COLLATE TRACKER, \"nie:contentCreated\" INTEGER)"
        );
        let stored_sql = format!(
            "CREATE TABLE \"{stored}\" (ID INTEGER NOT NULL, \"nie:isStoredAs\" INTEGER NOT NULL)"
        );
        let long = "word ".repeat(500);
        let data = build::database(&[
            (
                "Resource",
                "CREATE TABLE Resource (ID INTEGER NOT NULL PRIMARY KEY, Uri TEXT, BlankNode INTEGER DEFAULT 0, UNIQUE (Uri))",
                vec![
                    (7, vec![Cell::Null, text("file:///home/ada/Documents/a%20plan.txt"), Cell::Integer(0)]),
                    (8, vec![Cell::Null, text("urn:fileid:1a2b:77"), Cell::Integer(0)]),
                    (9, vec![Cell::Null, text("file:///home/ada/Documents"), Cell::Integer(0)]),
                ],
            ),
            (
                &files,
                &files_sql,
                vec![
                    (
                        7,
                        vec![
                            Cell::Null,
                            Cell::Integer(1_772_615_411),
                            text("2026-03-04T09:10:11.500000Z"),
                            Cell::Integer(2500),
                            text("a plan.txt"),
                            text("2026-03-04T09:10:11.500000Z"),
                        ],
                    ),
                    (
                        9,
                        vec![
                            Cell::Null,
                            Cell::Null,
                            Cell::Null,
                            Cell::Null,
                            text("Documents"),
                            Cell::Integer(1_772_615_000),
                        ],
                    ),
                ],
            ),
            (
                &objects,
                &objects_sql,
                vec![(
                    7,
                    vec![
                        Cell::Null,
                        text("file:///home/ada/Documents/a%20plan.txt"),
                        Cell::Integer(2500),
                    ],
                )],
            ),
            (
                &sources_of,
                &sources_sql,
                vec![(1, vec![Cell::Integer(7), Cell::Integer(1)])],
            ),
            (
                &interpreted,
                &interpreted_sql,
                vec![(1, vec![Cell::Integer(7), Cell::Integer(8)])],
            ),
            (
                &elements,
                &elements_sql,
                vec![
                    (
                        8,
                        vec![
                            Cell::Null,
                            text("The plan"),
                            text("text/plain"),
                            text(&long),
                            text("2026-03-01T08:00:00Z"),
                        ],
                    ),
                    // Something the index describes that is no file.
                    (
                        30,
                        vec![Cell::Null, text("Loose"), Cell::Null, Cell::Null, Cell::Null],
                    ),
                ],
            ),
            (&stored, &stored_sql, vec![]),
        ]);
        let entries = read(vec![SourceFile::from_bytes(
            "/home/ada/.cache/tracker3/files/meta.db",
            data,
        )]);
        assert_eq!(entries.len(), 2, "{entries:#?}");
        let plan = &entries[0];
        assert_eq!(plan["uri"], "file:///home/ada/Documents/a%20plan.txt");
        assert_eq!(plan["target_path"], "/home/ada/Documents/a plan.txt");
        assert_eq!(plan["file_name"], "a plan.txt");
        assert_eq!(plan["size"], 2500);
        assert_eq!(plan["modified"], 1_772_615_411_500_i64);
        assert_eq!(plan["accessed"], 1_772_615_411_000_i64);
        assert_eq!(plan["kind"], "Documents");
        assert_eq!(plan["mime_type"], "text/plain");
        assert_eq!(plan["title"], "The plan");
        assert_eq!(plan["content_created"], 1_772_352_000_000_i64);
        assert_eq!(plan["text_length"], 2500);
        assert_eq!(plan["text"].as_str().unwrap().len(), 2000);
        // The folder is only listed, and its address is in the other table.
        let folder = &entries[1];
        assert_eq!(folder["target_path"], "/home/ada/Documents");
        assert_eq!(folder["file_name"], "Documents");
        assert_eq!(folder["modified"], 1_772_615_000_000_i64);
        assert_eq!(folder["kind"], Value::Null);
        assert_eq!(folder["text"], Value::Null);
    }

    #[test]
    fn a_database_without_the_files_says_so() {
        let data = build::database(&[(
            "Resource",
            "CREATE TABLE Resource (ID INTEGER NOT NULL PRIMARY KEY, Uri TEXT)",
            vec![(1, vec![Cell::Null, text("urn:example")])],
        )]);
        let entries = read(vec![
            SourceFile::from_bytes("/home/ada/.cache/tracker3/files/meta.db", data),
            SourceFile::from_bytes("/home/ada/.cache/tracker3/files/meta.db-shm", vec![0u8; 8]),
        ]);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("no table of files"));
        let other = read(vec![SourceFile::from_bytes(
            "/home/ada/.cache/tracker3/files/meta.db",
            b"not a database".to_vec(),
        )]);
        assert!(other[0]["error"].is_string());
    }

    #[test]
    fn tables_are_told_apart_by_what_they_hold() {
        let files = format!("{GROUP}FileSystem_nfo:FileDataObject");
        assert!(holds(&files, FILES));
        assert!(holds(FILES, FILES));
        assert!(holds(&format!("{GROUP}FileSystem_nie:DataObject"), OBJECTS));
        assert!(!holds(
            &format!("{GROUP}FileSystem_nie:DataObject_nie:dataSource"),
            OBJECTS
        ));
        assert_eq!(
            group_of(&format!("{GROUP}Pictures_nie:InformationElement"), ELEMENTS),
            Some("Pictures")
        );
        assert_eq!(group_of(ELEMENTS, ELEMENTS), None);
    }
}
