//! What OneDrive and Google Drive know of the files they sync.
//!
//! Each keeps a database of every file and folder it syncs for an account:
//! the name, where it sits, its size and dates, and whether it was deleted
//! here or in the cloud. The databases describe files that are only in
//! the cloud, never having been downloaded, and files since removed, and
//! they tie a local folder to the account and the library it syncs with.
//!
//! OneDrive (`onedrive_files`), from `SyncEngineDatabase.db` in each
//! account's settings folder. One entry for each row, told apart by
//! `record`:
//!   `file`, `folder`   an item OneDrive syncs
//!   `scope`            a library that is synced, and the local folder it
//!                      is synced to
//!   `operation`        a request OneDrive made of its service: when,
//!                      which, and how it was answered
//! Entry fields:
//!   source, username, user_sid   the database, and whose profile it is in
//!   account            the settings folder: `Personal`, `Business1`
//!   record
//!   resource_id, parent_resource_id   OneDrive's identifiers
//!   name               the file's or folder's name
//!   path               where it is on this machine, worked out from its
//!                      folders and the folder its library is synced to;
//!                      from the library down where that folder is unknown
//!   size               in bytes
//!   last_change        when the file last changed, UTC epoch ms
//!   etag, status       OneDrive's version mark and state number
//!   shared, locally_deleted, server_deleted   as OneDrive marks them
//!   local_hash         the hash OneDrive took of the file, in hex
//!   created_by, modified_by   as the service names them
//!   first_hydration, last_hydration, hydration_count
//!                      when a cloud-only file's content was first and
//!                      last brought down to this machine, and how often
//!   scope_id, web_url, local_folder   for a scope: its identifier, its
//!                      address, and the folder it is synced to
//!   timestamp, operation, result_code, bytes, scenario
//!                      for an operation
//!   error              why a database or a table could not be read
//!
//! Google Drive (`google_drive_logs`), from each account's
//! `metadata_sqlite_db` and `mirror_metadata_sqlite.db`, and the program's
//! own log:
//!   `item`   a file or folder Drive knows of
//!   `log`    a line of `drive_fs.txt`
//! Entry fields:
//!   source, username, user_sid
//!   account            the account's folder, which is its number
//!   record
//!   stable_id, cloud_id   Drive's number for the item here and its
//!                      identifier in the cloud
//!   name, path         its name, and its folders from the top of the
//!                      drive down
//!   is_folder, mime_type, size
//!   modified, viewed_by_me, shared_with_me   UTC epoch ms
//!   trashed, starred, is_owner, is_tombstone
//!   local_inserted     when this machine first learnt of the item
//!   local_content_modified   when its content was changed here
//!   trashed_locally, trashed_locally_name   set for an item deleted on
//!                      this machine, with the name it was given in the bin
//!   zone_identifier    where a file Drive downloaded is marked as from
//!   timestamp, level, thread, location, message   for a log line: lines
//!                      with no time of their own are part of the one before
//!   error
//!
//! Both programs hold their databases open; the log of changes beside each
//! is read with it.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::sqlite::{Database, Row, Value as Cell};
use crate::srum::built_ms;
use crate::{ParseError, Parser, SourceFile};

fn file_name(source: &SourceFile) -> String {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// The folder a source is in, by name.
fn folder_name(source: &SourceFile) -> Option<&str> {
    let mut parts = source.original_path.rsplit(['\\', '/']);
    parts.next();
    parts.next()
}

fn blank(fields: &[&str], source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("account".into(), json!(folder_name(source)));
    entry.insert("record".into(), json!(record));
    entry
}

/// A source, and its database or why it could not be opened.
type Opened<'s> = (&'s SourceFile, Result<Database<'s>, String>);

/// When a file's content was first and last brought down, and how often.
type Hydration = (Option<i64>, Option<i64>, Option<i64>);

/// Opens the databases named `wanted` among the sources, each with the log
/// beside it.
fn opened<'s>(sources: &'s [SourceFile], wanted: &[&str]) -> Result<Vec<Opened<'s>>, ParseError> {
    let mut out = Vec::new();
    for source in sources
        .iter()
        .filter(|s| wanted.contains(&file_name(s).as_str()))
    {
        out.push((source, crate::sqlite::open_beside(sources, source)?));
    }
    Ok(out)
}

/// Reads a table if the database has it; a table that stops being
/// readable is an entry that says so.
/// Reads a table's rows. A database without the table is not at fault
/// (the tables have come and gone over the programs' versions), but a
/// reader has to be able to tell "no rows" from "no table", so a note
/// says which tables were not there.
fn table(
    database: &Database<'_>,
    name: &str,
    failed: &mut dyn FnMut(String),
    each: &mut dyn FnMut(i64, &Row<'_>),
) {
    if !database.has_table(name) {
        crate::notes::add(format!(
            "a sync database has no table `{name}`: nothing is given from it"
        ));
        return;
    }
    let outcome = database.rows(name, &mut |number, row| {
        each(number, row);
        Ok(())
    });
    if let Err(reason) = outcome {
        failed(format!("{name}: {reason}"));
    }
}

fn seconds(row: &Row<'_>, column: &str) -> Option<i64> {
    row.integer(column)
        .filter(|s| *s > 0)
        .and_then(|s| s.checked_mul(1000))
}

fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|value| value != 0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------------ OneDrive

pub struct OneDriveFiles;

const ONEDRIVE_FIELDS: [&str; 32] = [
    "source",
    "username",
    "user_sid",
    "account",
    "record",
    "resource_id",
    "parent_resource_id",
    "name",
    "path",
    "size",
    "last_change",
    "etag",
    "status",
    "shared",
    "locally_deleted",
    "server_deleted",
    "local_hash",
    "created_by",
    "modified_by",
    "first_hydration",
    "last_hydration",
    "hydration_count",
    "scope_id",
    "web_url",
    "local_folder",
    "timestamp",
    "operation",
    "result_code",
    "bytes",
    "scenario",
    "resync_state",
    "error",
];

fn onedrive(source: &SourceFile, database: &Database<'_>, entries: &mut Vec<Value>) {
    let mut problems = Vec::new();
    let mut failed = |reason: String| problems.push(reason);
    // Each library's local folder, each folder's name and parent, and
    // what is known of each item beside its own row.
    let mut scopes: HashMap<String, Option<String>> = HashMap::new();
    let mut folders: HashMap<String, (String, String)> = HashMap::new();
    let mut people: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let mut hydrated: HashMap<String, Hydration> = HashMap::new();
    let key = |row: &Row<'_>, column: &str| row.text(column).unwrap_or_default().to_lowercase();
    table(
        database,
        "od_ScopeInfo_Records",
        &mut failed,
        &mut |_, row| {
            scopes.insert(
                key(row, "scopeID"),
                row.text("lastKnownFolderPath").filter(|p| !p.is_empty()),
            );
        },
    );
    table(
        database,
        "od_ClientFolder_Records",
        &mut failed,
        &mut |_, row| {
            folders.insert(
                key(row, "resourceID"),
                (
                    row.text("folderName").unwrap_or_default(),
                    key(row, "parentResourceID"),
                ),
            );
        },
    );
    table(
        database,
        "od_GraphMetadata_Records",
        &mut failed,
        &mut |_, row| {
            let named = |column: &str| row.text(column).filter(|name| !name.is_empty());
            people.insert(
                key(row, "resourceID"),
                (named("createdBy"), named("modifiedBy")),
            );
        },
    );
    table(database, "od_HydrationData", &mut failed, &mut |_, row| {
        hydrated.insert(
            key(row, "resourceID"),
            (
                seconds(row, "firstHydrationTime"),
                seconds(row, "lastHydrationTime"),
                row.integer("hydrationCount"),
            ),
        );
    });
    // An item's place: its folders up to its library, then the folder the
    // library is synced to.
    let path_of = |name: &str, parent: &str| {
        let mut parts = vec![name.to_string()];
        let mut at = parent.to_string();
        for _ in 0..256 {
            if let Some(local) = scopes.get(&at) {
                if let Some(local) = local {
                    parts.push(local.trim_end_matches('\\').to_string());
                }
                break;
            }
            match folders.get(&at) {
                Some((folder, above)) => {
                    parts.push(folder.clone());
                    at = above.clone();
                }
                None => break,
            }
        }
        parts.reverse();
        parts.join("\\")
    };
    let mut out = Vec::new();
    let mut item = |row: &Row<'_>, record: &str, name: &str, status: &str| {
        let mut entry = blank(&ONEDRIVE_FIELDS, source, record);
        let (id, parent) = (key(row, "resourceID"), key(row, "parentResourceID"));
        let name = row.text(name).unwrap_or_default();
        entry.insert("path".into(), json!(path_of(&name, &parent)));
        entry.insert("name".into(), json!(name));
        entry.insert("etag".into(), json!(row.text("eTag")));
        entry.insert("status".into(), json!(row.integer(status)));
        entry.insert("resync_state".into(), json!(row.integer("resyncState")));
        entry.insert("shared".into(), json!(flag(row, "sharedItem")));
        entry.insert("locally_deleted".into(), json!(flag(row, "locallyDeleted")));
        entry.insert("server_deleted".into(), json!(flag(row, "serverDeleted")));
        if record == "file" {
            entry.insert("size".into(), json!(row.integer("size")));
            entry.insert("last_change".into(), json!(seconds(row, "lastChange")));
            entry.insert(
                "local_hash".into(),
                json!(row.blob("localHashDigest").map(hex)),
            );
            if let Some((created, modified)) = people.get(&id) {
                entry.insert("created_by".into(), json!(created));
                entry.insert("modified_by".into(), json!(modified));
            }
            if let Some((first, last, count)) = hydrated.get(&id) {
                entry.insert("first_hydration".into(), json!(first));
                entry.insert("last_hydration".into(), json!(last));
                entry.insert("hydration_count".into(), json!(count));
            }
        }
        entry.insert("resource_id".into(), json!(id));
        entry.insert("parent_resource_id".into(), json!(parent));
        out.push(Value::Object(entry));
    };
    table(
        database,
        "od_ClientFolder_Records",
        &mut failed,
        &mut |_, row| item(row, "folder", "folderName", "folderStatus"),
    );
    table(
        database,
        "od_ClientFile_Records",
        &mut failed,
        &mut |_, row| item(row, "file", "fileName", "fileStatus"),
    );
    table(
        database,
        "od_ScopeInfo_Records",
        &mut failed,
        &mut |_, row| {
            let mut entry = blank(&ONEDRIVE_FIELDS, source, "scope");
            entry.insert("scope_id".into(), json!(key(row, "scopeID")));
            entry.insert(
                "web_url".into(),
                json!(row.text("webURL").filter(|u| !u.is_empty())),
            );
            entry.insert(
                "local_folder".into(),
                json!(row.text("lastKnownFolderPath").filter(|p| !p.is_empty())),
            );
            out.push(Value::Object(entry));
        },
    );
    table(
        database,
        "od_ServiceOperationHistory",
        &mut failed,
        &mut |_, row| {
            let mut entry = blank(&ONEDRIVE_FIELDS, source, "operation");
            entry.insert("timestamp".into(), json!(seconds(row, "timestamp")));
            entry.insert("scope_id".into(), json!(key(row, "scopeId")));
            entry.insert("operation".into(), json!(row.text("operationName")));
            entry.insert("result_code".into(), json!(row.integer("resultCode")));
            let bytes = match row.cell("sizeInBytes") {
                Some(Cell::Real(size)) => Some(*size as i64),
                Some(Cell::Integer(size)) => Some(*size),
                _ => None,
            };
            entry.insert("bytes".into(), json!(bytes));
            entry.insert("scenario".into(), json!(row.text("scenarioName")));
            out.push(Value::Object(entry));
        },
    );
    entries.extend(out);
    for reason in problems {
        let mut entry = blank(&ONEDRIVE_FIELDS, source, "error");
        entry.insert("record".into(), Value::Null);
        entry.insert("error".into(), json!(reason));
        entries.push(Value::Object(entry));
    }
}

impl Parser for OneDriveFiles {
    fn artifact_id(&self) -> &'static str {
        "onedrive_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on a Mac; only the folder differs.
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ONEDRIVE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, database) in opened(sources, &["syncenginedatabase.db"])? {
            match database {
                Ok(database) => onedrive(source, &database, &mut entries),
                Err(reason) => {
                    let mut entry = blank(&ONEDRIVE_FIELDS, source, "");
                    entry.insert("record".into(), Value::Null);
                    entry.insert("error".into(), json!(reason));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------------- Google Drive

pub struct GoogleDrive;

const DRIVE_FIELDS: [&str; 30] = [
    "source",
    "username",
    "user_sid",
    "account",
    "record",
    "stable_id",
    "cloud_id",
    "name",
    "path",
    "is_folder",
    "mime_type",
    "size",
    "modified",
    "viewed_by_me",
    "shared_with_me",
    "trashed",
    "starred",
    "is_owner",
    "is_tombstone",
    "local_inserted",
    "local_content_modified",
    "trashed_locally",
    "trashed_locally_name",
    "zone_identifier",
    "timestamp",
    "level",
    "thread",
    "location",
    "message",
    "error",
];

/// A property's value as text: Drive keeps numbers and text alike as the
/// characters of them.
fn property(row: &Row<'_>) -> Option<String> {
    match row.cell("value")? {
        Cell::Integer(number) => Some(number.to_string()),
        Cell::Real(number) => Some(number.to_string()),
        Cell::Text(text) => Some(text.clone()),
        Cell::Blob(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Cell::Null => None,
    }
}

fn drive_items(source: &SourceFile, database: &Database<'_>, entries: &mut Vec<Value>) {
    let mut problems = Vec::new();
    let mut failed = |reason: String| problems.push(reason);
    let mut properties: HashMap<i64, HashMap<String, String>> = HashMap::new();
    table(database, "item_properties", &mut failed, &mut |_, row| {
        if let (Some(item), Some(key), Some(value)) = (
            row.integer("item_stable_id"),
            row.text("key"),
            property(row),
        ) {
            properties.entry(item).or_default().insert(key, value);
        }
    });
    let mut parents: HashMap<i64, i64> = HashMap::new();
    table(database, "stable_parents", &mut failed, &mut |_, row| {
        if let (Some(item), Some(parent)) = (
            row.integer("item_stable_id"),
            row.integer("parent_stable_id"),
        ) {
            parents.insert(item, parent);
        }
    });
    // An item's name is in its row, or failing that among its properties.
    let mut names: HashMap<i64, String> = HashMap::new();
    table(database, "items", &mut failed, &mut |number, row| {
        let id = row.integer("stable_id").unwrap_or(number);
        let name = row
            .text("local_title")
            .filter(|name| !name.is_empty())
            .or_else(|| {
                properties
                    .get(&id)
                    .and_then(|own| own.get("local-title"))
                    .cloned()
            });
        names.insert(id, name.unwrap_or_default());
    });
    let path_of = |id: i64| {
        let mut parts = Vec::new();
        let mut at = id;
        for _ in 0..256 {
            match names.get(&at) {
                Some(name) if !name.is_empty() => parts.push(name.clone()),
                _ => {}
            }
            match parents.get(&at) {
                Some(parent) if *parent != at => at = *parent,
                _ => break,
            }
        }
        parts.reverse();
        parts.join("\\")
    };
    let mut out = Vec::new();
    table(database, "items", &mut failed, &mut |number, row| {
        let id = row.integer("stable_id").unwrap_or(number);
        let mut entry = blank(&DRIVE_FIELDS, source, "item");
        let own = properties.get(&id);
        let number_of = |key: &str| {
            own.and_then(|own| own.get(key))
                .and_then(|v| v.trim().parse::<i64>().ok())
        };
        let date = |column: &str| row.integer(column).filter(|ms| *ms > 0);
        entry.insert("stable_id".into(), json!(id));
        entry.insert("cloud_id".into(), json!(row.text("id")));
        entry.insert(
            "name".into(),
            json!(names.get(&id).filter(|name| !name.is_empty())),
        );
        entry.insert(
            "path".into(),
            json!(Some(path_of(id)).filter(|path| !path.is_empty())),
        );
        entry.insert("is_folder".into(), json!(flag(row, "is_folder")));
        entry.insert("mime_type".into(), json!(row.text("mime_type")));
        entry.insert("size".into(), json!(row.integer("file_size")));
        entry.insert("modified".into(), json!(date("modified_date")));
        entry.insert("viewed_by_me".into(), json!(date("viewed_by_me_date")));
        entry.insert("shared_with_me".into(), json!(date("shared_with_me_date")));
        entry.insert("trashed".into(), json!(flag(row, "trashed")));
        entry.insert("starred".into(), json!(flag(row, "starred")));
        entry.insert("is_owner".into(), json!(flag(row, "is_owner")));
        entry.insert("is_tombstone".into(), json!(flag(row, "is_tombstone")));
        entry.insert(
            "local_inserted".into(),
            json!(number_of("local-insertion-time").filter(|ms| *ms > 0)),
        );
        entry.insert(
            "local_content_modified".into(),
            json!(number_of("local-content-modified-date").filter(|ms| *ms > 0)),
        );
        entry.insert(
            "trashed_locally".into(),
            json!(number_of("trashed-locally").map(|value| value != 0)),
        );
        let text_of = |key: &str| {
            own.and_then(|own| own.get(key))
                .filter(|text| !text.trim().is_empty())
        };
        entry.insert(
            "trashed_locally_name".into(),
            json!(text_of("trashed-locally-name")),
        );
        entry.insert(
            "zone_identifier".into(),
            json!(text_of("drivefs.Zone.Identifier")),
        );
        out.push(Value::Object(entry));
    });
    entries.extend(out);
    for reason in problems {
        let mut entry = blank(&DRIVE_FIELDS, source, "");
        entry.insert("record".into(), Value::Null);
        entry.insert("error".into(), json!(reason));
        entries.push(Value::Object(entry));
    }
}

/// The program's own log: a time in UTC with a letter for the level run
/// onto it, the thread in brackets, the place in the code, the text.
fn drive_log(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let text = String::from_utf8_lossy(&bytes_of(source)?).into_owned();
    let first = entries.len();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let stamped = line.split_once(' ').and_then(|(stamp, rest)| {
            let (date, clock) = stamp.split_once('T')?;
            let at = clock.find('Z')?;
            let mut parts = date.split('-');
            let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
            let (whole, fraction) = clock[..at].split_once('.').unwrap_or((&clock[..at], "0"));
            let millis: i64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
            let when = built_ms(&format!("{year}/{month}/{day}:{whole}"))? + millis;
            Some((when, &clock[at + 1..], rest))
        });
        let Some((when, level, rest)) = stamped else {
            if let Some(Value::Object(before)) =
                entries.get_mut(first..).and_then(|own| own.last_mut())
            {
                let had = before["message"].as_str().unwrap_or("").to_string();
                before.insert("message".into(), json!(format!("{had}\n{line}")));
            } else if !line.trim().is_empty() {
                let mut entry = blank(&DRIVE_FIELDS, source, "log");
                entry.insert("account".into(), Value::Null);
                entry.insert("message".into(), json!(line));
                entries.push(Value::Object(entry));
            }
            continue;
        };
        let mut entry = blank(&DRIVE_FIELDS, source, "log");
        entry.insert("account".into(), Value::Null);
        entry.insert("timestamp".into(), json!(when));
        entry.insert("level".into(), json!(Some(level).filter(|l| !l.is_empty())));
        let mut rest = rest;
        if let Some((thread, after)) = rest.strip_prefix('[').and_then(|r| r.split_once("] ")) {
            entry.insert("thread".into(), json!(thread));
            rest = after;
        }
        // `file.cc:117:Function` and then the text.
        let (location, message) = match rest.split_once(' ') {
            Some((place, message)) if place.contains(':') => (Some(place), message),
            _ => (None, rest),
        };
        entry.insert("location".into(), json!(location));
        entry.insert("message".into(), json!(message));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for GoogleDrive {
    fn artifact_id(&self) -> &'static str {
        "google_drive_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on a Mac; only the folder differs.
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &DRIVE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, database) in opened(
            sources,
            &["metadata_sqlite_db", "mirror_metadata_sqlite.db"],
        )? {
            match database {
                Ok(database) => drive_items(source, &database, &mut entries),
                Err(reason) => {
                    let mut entry = blank(&DRIVE_FIELDS, source, "");
                    entry.insert("record".into(), Value::Null);
                    entry.insert("error".into(), json!(reason));
                    entries.push(Value::Object(entry));
                }
            }
        }
        for source in sources {
            let name = file_name(source);
            if name.starts_with("drive_fs") && name.ends_with(".txt") {
                drive_log(source, &mut entries)?;
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_without_a_table_says_which_and_gives_the_rest() {
        let scopes = (
            "od_ScopeInfo_Records",
            "CREATE TABLE od_ScopeInfo_Records (scopeID TEXT PRIMARY KEY NOT NULL, webURL TEXT, lastKnownFolderPath TEXT)",
            vec![(1, vec![text("ROOT1"), text("https://example.com/ada"), Cell::Null])],
        );
        let source = SourceFile::from_bytes(
            r"C:\Users\ada\AppData\Local\Microsoft\OneDrive\settings\Personal\SyncEngineDatabase.db",
            database(&[scopes]),
        );
        let (entries, said) = crate::notes::taking(|| OneDriveFiles.parse(&[source]).unwrap());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["record"], "scope");
        assert!(
            said.iter()
                .any(|note| note.contains("od_ClientFile_Records")),
            "{said:?}"
        );
        assert!(!said
            .iter()
            .any(|note| note.contains("od_ScopeInfo_Records")));
    }
    use crate::sqlite::build::database;

    fn declared(fields: &[&str], entries: &[Value]) {
        let mut wanted = fields.to_vec();
        wanted.sort_unstable();
        for entry in entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, wanted);
        }
    }

    fn text(value: &str) -> Cell {
        Cell::Text(value.to_string())
    }

    /// 2024-03-01 00:00:00 UTC, in seconds.
    const MARCH: i64 = 1_709_251_200;

    fn sync_engine() -> SourceFile {
        let folder = |id: &str, parent: &str, name: &str| {
            (
                0,
                vec![
                    text(id),
                    text(parent),
                    text(parent),
                    text("e"),
                    text(name),
                    Cell::Null,
                    Cell::Integer(7),
                ],
            )
        };
        let tables = [
            (
                "od_ScopeInfo_Records",
                "CREATE TABLE od_ScopeInfo_Records (scopeID TEXT PRIMARY KEY NOT NULL, webURL TEXT, lastKnownFolderPath TEXT)",
                vec![
                    (1, vec![text("ROOT1"), text("https://example-my.sharepoint.com/personal/ada"), text(r"C:\Users\ada\OneDrive\")]),
                    (2, vec![text("vault"), text(""), Cell::Null]),
                ],
            ),
            (
                "od_ClientFolder_Records",
                "CREATE TABLE od_ClientFolder_Records (resourceID TEXT PRIMARY KEY NOT NULL, parentResourceID TEXT NOT NULL, parentScopeID TEXT NOT NULL, eTag TEXT NOT NULL, folderName TEXT NOT NULL, resyncState INTEGER, folderStatus INTEGER)",
                vec![folder("F1", "root1", "Plans"), folder("f2", "F1", "2024")],
            ),
            (
                "od_ClientFile_Records",
                "CREATE TABLE od_ClientFile_Records (resourceID TEXT PRIMARY KEY NOT NULL, parentResourceID TEXT NOT NULL, eTag TEXT NOT NULL, fileName TEXT NOT NULL, resyncState INTEGER, lastChange INTEGER, size INTEGER, fileStatus INTEGER, locallyDeleted INTEGER, serverDeleted INTEGER, sharedItem INTEGER, localHashDigest BLOB)",
                vec![
                    (1, vec![text("A1"), text("F2"), text("\"{A1},3\""), text("merger.docx"), Cell::Null, Cell::Integer(MARCH), Cell::Integer(71_566), Cell::Integer(2), Cell::Null, Cell::Integer(1), Cell::Integer(0), Cell::Blob(vec![0xAB, 0x01])]),
                    // In a library whose local folder is not known, and one
                    // whose folder is not in the database at all.
                    (2, vec![text("a2"), text("vault"), text("e"), text("secret.txt")]),
                    (3, vec![text("a3"), text("gone"), text("e"), text("orphan.txt")]),
                ],
            ),
            (
                "od_GraphMetadata_Records",
                "CREATE TABLE od_GraphMetadata_Records (resourceID TEXT PRIMARY KEY NOT NULL, createdBy TEXT NOT NULL, modifiedBy TEXT NOT NULL)",
                vec![(1, vec![text("a1"), text("Ada L"), text("")])],
            ),
            (
                "od_HydrationData",
                "CREATE TABLE od_HydrationData (resourceID TEXT PRIMARY KEY NOT NULL, firstHydrationTime INTEGER NOT NULL, lastHydrationTime INTEGER, hydrationCount INTEGER DEFAULT 1) WITHOUT ROWID",
                vec![(0, vec![text("a1"), Cell::Integer(MARCH + 60), Cell::Integer(MARCH + 120), Cell::Integer(2)])],
            ),
            (
                "od_ServiceOperationHistory",
                "CREATE TABLE od_ServiceOperationHistory (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, scopeId TEXT NOT NULL, operationName TEXT NOT NULL, resultCode INTEGER NOT NULL, sizeInBytes REAL, scenarioName TEXT)",
                vec![(9, vec![Cell::Null, Cell::Integer(MARCH), text("root1"), text("EnumChanges"), Cell::Integer(304), Cell::Real(941.0), text("Sync")])],
            ),
        ];
        SourceFile::from_bytes(
            r"C:\Users\ada\AppData\Local\Microsoft\OneDrive\settings\Personal\SyncEngineDatabase.db",
            database(&tables),
        )
    }

    #[test]
    fn onedrives_files_are_placed_under_the_folder_their_library_syncs_to() {
        let entries = OneDriveFiles.parse(&[sync_engine()]).unwrap();
        declared(&ONEDRIVE_FIELDS, &entries);
        let records: Vec<&str> = entries
            .iter()
            .map(|e| e["record"].as_str().unwrap())
            .collect();
        assert_eq!(
            records,
            [
                "folder",
                "folder",
                "file",
                "file",
                "file",
                "scope",
                "scope",
                "operation"
            ]
        );
        assert!(entries.iter().all(|entry| entry["error"].is_null()));
        assert_eq!(entries[0]["path"], r"C:\Users\ada\OneDrive\Plans");
        assert_eq!(entries[1]["path"], r"C:\Users\ada\OneDrive\Plans\2024");
        assert_eq!(entries[1]["status"], 7);
        let file = &entries[2];
        assert_eq!(file["username"], "ada");
        assert_eq!(file["account"], "Personal");
        assert_eq!(file["name"], "merger.docx");
        // Identifiers are matched whatever their case.
        assert_eq!(file["resource_id"], "a1");
        assert_eq!(file["parent_resource_id"], "f2");
        assert_eq!(
            file["path"],
            r"C:\Users\ada\OneDrive\Plans\2024\merger.docx"
        );
        assert_eq!(file["size"], 71_566);
        assert_eq!(file["last_change"], MARCH * 1000);
        assert_eq!(file["etag"], "\"{A1},3\"");
        assert_eq!(file["status"], 2);
        assert_eq!(file["locally_deleted"], Value::Null);
        assert_eq!(file["server_deleted"], true);
        assert_eq!(file["shared"], false);
        assert_eq!(file["local_hash"], "ab01");
        assert_eq!(file["created_by"], "Ada L");
        assert_eq!(file["modified_by"], Value::Null);
        assert_eq!(file["first_hydration"], (MARCH + 60) * 1000);
        assert_eq!(file["last_hydration"], (MARCH + 120) * 1000);
        assert_eq!(file["hydration_count"], 2);
        // Without the library's folder, from the library down; without
        // the folder it was in, the name alone.
        assert_eq!(entries[3]["path"], "secret.txt");
        assert_eq!(entries[3]["size"], Value::Null);
        assert_eq!(entries[4]["path"], "orphan.txt");
        let scope = &entries[5];
        assert_eq!(scope["scope_id"], "root1");
        assert_eq!(
            scope["web_url"],
            "https://example-my.sharepoint.com/personal/ada"
        );
        assert_eq!(scope["local_folder"], r"C:\Users\ada\OneDrive\");
        assert_eq!(entries[6]["local_folder"], Value::Null);
        let operation = &entries[7];
        assert_eq!(operation["timestamp"], MARCH * 1000);
        assert_eq!(operation["operation"], "EnumChanges");
        assert_eq!(operation["result_code"], 304);
        assert_eq!(operation["bytes"], 941);
        assert_eq!(operation["scenario"], "Sync");

        let junk = SourceFile::from_bytes(
            r"C:\Users\bob\AppData\Local\Microsoft\OneDrive\settings\Business1\SyncEngineDatabase.db",
            b"junk".to_vec(),
        );
        let other =
            SourceFile::from_bytes(r"C:\x\settings\Personal\SafeDelete.db", b"junk".to_vec());
        let entries = OneDriveFiles.parse(&[junk, other]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["account"], "Business1");
    }

    #[test]
    fn google_drives_items_have_their_folders_and_what_was_done_here() {
        let item = |id: i64, cloud: &str, title: Cell, folder: i64, trashed: i64| {
            (
                id,
                vec![
                    Cell::Null,
                    text(cloud),
                    Cell::Null,
                    Cell::Integer(trashed),
                    Cell::Integer(0),
                    Cell::Integer(1),
                    text(if folder == 1 {
                        "application/vnd.google-apps.folder"
                    } else {
                        "application/pdf"
                    }),
                    Cell::Integer(folder),
                    Cell::Integer(1_709_251_200_000),
                    Cell::Integer(0),
                    Cell::Integer(1_709_251_260_000),
                    Cell::Integer(4096),
                    Cell::Integer(0),
                    title,
                ],
            )
        };
        let property = |item: i64, key: &str, value: Cell| {
            (
                0,
                vec![Cell::Integer(item), text(key), value, Cell::Integer(2)],
            )
        };
        let tables = [
            (
                "items",
                "CREATE TABLE \"items\" (\"stable_id\" INTEGER PRIMARY KEY NOT NULL, \"id\" TEXT UNIQUE NOT NULL, \"proto\" BLOB, \"trashed\" BOOLEAN NOT NULL, \"starred\" BOOLEAN NOT NULL, \"is_owner\" BOOLEAN NOT NULL, \"mime_type\" TEXT NOT NULL COLLATE NOCASE, \"is_folder\" BOOLEAN NOT NULL, \"modified_date\" INTEGER, \"shared_with_me_date\" INTEGER, \"viewed_by_me_date\" INTEGER, \"file_size\" INTEGER, \"is_tombstone\" BOOLEAN, \"local_title\" TEXT)",
                vec![
                    item(100, "root", text("My Drive"), 1, 0),
                    item(101, "fld", text("Reports"), 1, 0),
                    // Named only among its properties, and deleted here.
                    item(102, "doc", Cell::Null, 0, 1),
                ],
            ),
            (
                "stable_parents",
                "CREATE TABLE \"stable_parents\" (\"item_stable_id\" INTEGER NOT NULL, \"parent_stable_id\" INTEGER NOT NULL, \"local_title_hash\" INTEGER NOT NULL, PRIMARY KEY(\"item_stable_id\", \"parent_stable_id\"))",
                vec![
                    (1, vec![Cell::Integer(101), Cell::Integer(100), Cell::Integer(0)]),
                    (2, vec![Cell::Integer(102), Cell::Integer(101), Cell::Integer(0)]),
                ],
            ),
            (
                "item_properties",
                "CREATE TABLE \"item_properties\" (\"item_stable_id\" INTEGER NOT NULL, \"key\" TEXT NOT NULL, \"value\" BLOB NOT NULL, \"value_type\" INTEGER NOT NULL, PRIMARY KEY(\"item_stable_id\", \"key\"))",
                vec![
                    property(102, "local-title", Cell::Blob(b"q3.pdf".to_vec())),
                    property(102, "local-insertion-time", Cell::Blob(b"1709251300000".to_vec())),
                    property(102, "trashed-locally", Cell::Integer(1)),
                    property(102, "trashed-locally-name", text("q3 (1).pdf")),
                    property(102, "drivefs.Zone.Identifier", Cell::Blob(b"[ZoneTransfer]\r\nZoneId=3".to_vec())),
                ],
            ),
        ];
        let log = "drive_fs log started\r\n\
                   2024-03-01T00:00:01.250ZI [14468:log_writer_thread] instrumentation.cc:117:OpenLogFile Logging to C:\\x\r\n\
                   \x20 enable_x: true\r\n\
                   2024-03-01T00:00:02.000ZE [1:Main] no place here\r\n";
        let sources = [
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\Google\DriveFS\1234567890\metadata_sqlite_db",
                database(&tables),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\Google\DriveFS\Logs\drive_fs.txt",
                log.as_bytes().to_vec(),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\Google\DriveFS\pid.txt",
                b"1".to_vec(),
            ),
        ];
        let entries = GoogleDrive.parse(&sources).unwrap();
        declared(&DRIVE_FIELDS, &entries);
        assert_eq!(entries.len(), 6);
        assert!(entries.iter().all(|entry| entry["error"].is_null()));
        assert_eq!(entries[0]["path"], "My Drive");
        assert_eq!(entries[1]["path"], r"My Drive\Reports");
        assert_eq!(entries[1]["is_folder"], true);
        let file = &entries[2];
        assert_eq!(file["account"], "1234567890");
        assert_eq!(file["record"], "item");
        assert_eq!(
            (&file["stable_id"], &file["cloud_id"]),
            (&json!(102), &json!("doc"))
        );
        assert_eq!(file["name"], "q3.pdf");
        assert_eq!(file["path"], r"My Drive\Reports\q3.pdf");
        assert_eq!(file["mime_type"], "application/pdf");
        assert_eq!(file["size"], 4096);
        assert_eq!(file["modified"], 1_709_251_200_000i64);
        assert_eq!(file["viewed_by_me"], 1_709_251_260_000i64);
        assert_eq!(file["shared_with_me"], Value::Null);
        assert_eq!(
            (&file["trashed"], &file["starred"], &file["is_owner"]),
            (&json!(true), &json!(false), &json!(true))
        );
        assert_eq!(file["local_inserted"], 1_709_251_300_000i64);
        assert_eq!(file["trashed_locally"], true);
        assert_eq!(file["trashed_locally_name"], "q3 (1).pdf");
        assert_eq!(file["zone_identifier"], "[ZoneTransfer]\r\nZoneId=3");

        // The log: a first line with no time, then lines with one.
        assert_eq!(entries[3]["message"], "drive_fs log started");
        assert_eq!(entries[3]["timestamp"], Value::Null);
        let line = &entries[4];
        assert_eq!(line["record"], "log");
        assert_eq!(line["account"], Value::Null);
        assert_eq!(line["timestamp"], 1_709_251_201_250i64);
        assert_eq!(line["level"], "I");
        assert_eq!(line["thread"], "14468:log_writer_thread");
        assert_eq!(line["location"], "instrumentation.cc:117:OpenLogFile");
        assert_eq!(line["message"], "Logging to C:\\x\n  enable_x: true");
        assert_eq!(entries[5]["level"], "E");
        assert_eq!(entries[5]["location"], Value::Null);
        assert_eq!(entries[5]["message"], "no place here");
    }
}
