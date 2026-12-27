//! What sites kept in a Chromium browser's lasting stores: `Local
//! Storage` and `IndexedDB`. Chrome, Chromium, Edge, Brave, Opera and
//! Vivaldi keep both the same way, in LevelDB stores in each profile
//! (see `leveldb` and `web_storage`). A web application keeps its own
//! state here and not in the history or the cookies: the account signed
//! in, drafts, what was last open, settings, and for some a copy of the
//! person's data to work on without a connection.
//!
//! `browser_local_storage`: one entry for each writing of each value a
//! site set with `localStorage`, the latest and those before it that
//! the store still holds.
//!   source               the store's folder
//!   username, user_sid, browser, profile
//!   site                 the origin the value belongs to
//!   name, value          as the page set them; a long value is cut
//!   value_length         the value's whole length, in characters
//!   record_state         `in force`, or `replaced` or `removed` for a
//!                        writing a later one put aside
//!   sequence             the writing's place in the store's order
//!   site_last_written    UTC epoch ms: when the site last changed
//!                        anything in its storage
//!   site_last_accessed   UTC epoch ms: when the site's storage was
//!                        last opened
//!   error
//!
//! `browser_indexeddb`: one entry for each writing of each record of
//! each object store of each site's databases.
//!   source               the store's folder
//!   username, user_sid, browser, profile
//!   site                 the origin, from the store's name
//!   database, object_store
//!                        by name, or by number where the store holds
//!                        no name
//!   record_key           the record's own key
//!   value                what the record holds, as the page's script
//!                        wrote it; one too long to give whole is given
//!                        as its text, cut
//!   value_length         the length of the value as text
//!   value_cut            whether `value` is the cut text
//!   value_file           the file the value was in, where it had one
//!                        of its own beside the store
//!   record_state, sequence
//!                        as above
//!   error
//!
//! Times in the values themselves are as the site wrote them.

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser_data::begin;
use crate::claude_desktop_conversations::{common, from_own_file, own_file, parts, Store, Version};
use crate::leveldb::{self, varint};
use crate::lnk::bytes_of;
use crate::web_storage::{local_key, local_text, record_key, record_value, LocalKey, RecordValue};
use crate::{ParseError, Parser, SourceFile};

/// The most of a value given, in characters.
const MOST: usize = 16_000;

const LOCAL_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "site",
    "name",
    "value",
    "value_length",
    "record_state",
    "sequence",
    "site_last_written",
    "site_last_accessed",
    "error",
];

const INDEXED_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "site",
    "database",
    "object_store",
    "record_key",
    "value",
    "value_length",
    "value_cut",
    "value_file",
    "record_state",
    "sequence",
    "error",
];

/// The folder a store's file is in.
fn folder_of(path: &str) -> &str {
    path.rsplit_once(['\\', '/'])
        .map_or("", |(folder, _)| folder)
}

/// The profile a store belongs to: the folder that the one named
/// `holder` is in.
fn profile_of(path: &str, holder: &str) -> Option<String> {
    let parts = parts(path);
    let at = parts
        .iter()
        .rposition(|part| part.eq_ignore_ascii_case(holder))?;
    Some(parts.get(at.checked_sub(1)?)?.to_string())
}

/// The first `MOST` characters of `text`, and how many it has.
fn cut(text: &str) -> (&str, usize) {
    let length = text.chars().count();
    match text.char_indices().nth(MOST) {
        Some((end, _)) => (&text[..end], length),
        None => (text, length),
    }
}

/// A time the browser wrote as microseconds since 1601, as UTC epoch ms.
fn browser_time(micros: u64) -> Option<i64> {
    let ms = i64::try_from(micros / 1000).ok()? - 11_644_473_600_000;
    (ms > 0).then_some(ms)
}

/// The first number of what the store keeps about a site: when it was
/// last written, or last opened. It is the first field of a small
/// message, a tag of 8 and a varint.
fn first_time(value: &[u8]) -> Option<i64> {
    match value {
        [8, rest @ ..] => browser_time(varint(rest, &mut 0)?),
        _ => None,
    }
}

/// The latest first, each writing once: one still in the log and
/// already in a table is one writing.
fn ordered<T>(versions: &mut Vec<T>, sequence: impl Fn(&T) -> u64) {
    versions.sort_by_key(|version| std::cmp::Reverse(sequence(version)));
    versions.dedup_by_key(|version| sequence(version));
}

fn state_of(age: usize, removed: bool) -> &'static str {
    match (age, removed) {
        (0, _) => "in force",
        (_, true) => "removed",
        (_, false) => "replaced",
    }
}

/// Reads every record of the files of one store into `take`, and gives
/// an entry for each file that could not be read to its end.
fn read_store(
    sources: &[SourceFile],
    files: &[usize],
    fields: &[&str],
    place: (&str, &str),
    take: &mut dyn FnMut(leveldb::Record, usize),
    entries: &mut Vec<Value>,
) {
    for file in files {
        let source = &sources[*file];
        let Some(kind) = leveldb::kind(&source.original_path) else {
            continue;
        };
        let read = bytes_of(source)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                leveldb::records(&bytes, kind, &mut |record| take(record, *file))
                    .map_err(|e| format!("not read to its end: {}", e.0))
            });
        if let Err(reason) = read {
            let mut entry = begin(source, fields);
            entry.insert("source".into(), json!(source.original_path));
            entry.insert(
                "profile".into(),
                json!(profile_of(&source.original_path, place.1)),
            );
            entry.insert("error".into(), json!(reason));
            let _ = place.0;
            entries.push(Value::Object(entry));
        }
    }
}

// ---------------------------------------------------- browser_local_storage

pub struct BrowserLocalStorage;

impl Parser for BrowserLocalStorage {
    fn artifact_id(&self) -> &'static str {
        "browser_local_storage"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        LOCAL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut stores: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (number, source) in sources.iter().enumerate() {
            if leveldb::kind(&source.original_path).is_some() {
                stores
                    .entry(folder_of(&source.original_path).to_string())
                    .or_default()
                    .push(number);
            }
        }
        let mut entries = Vec::new();
        for (folder, files) in stores {
            type Writing = (u64, Option<Vec<u8>>);
            let mut items: BTreeMap<(String, String), Vec<Writing>> = BTreeMap::new();
            // For each site, when it was last written and last opened,
            // each with the writing it is from.
            let mut about: BTreeMap<String, [(u64, Option<i64>); 2]> = BTreeMap::new();
            read_store(
                sources,
                &files,
                LOCAL_FIELDS,
                (&folder, "Local Storage"),
                &mut |record, _| match local_key(&record.key) {
                    LocalKey::Item { site, name } => items
                        .entry((site, name))
                        .or_default()
                        .push((record.sequence, record.value)),
                    LocalKey::About { site } => {
                        let which = usize::from(record.key.starts_with(b"METAACCESS:"));
                        let known = &mut about.entry(site).or_default()[which];
                        if record.sequence >= known.0 {
                            *known = (
                                record.sequence,
                                record.value.as_deref().and_then(first_time),
                            );
                        }
                    }
                    LocalKey::Other => {}
                },
                &mut entries,
            );
            let first = &sources[files[0]];
            let profile = profile_of(&first.original_path, "Local Storage");
            for ((site, name), mut writings) in items {
                ordered(&mut writings, |writing| writing.0);
                let removed = writings.first().is_some_and(|latest| latest.1.is_none());
                let times = about.get(&site);
                for (age, (sequence, value)) in writings.iter().enumerate() {
                    let Some(value) = value else {
                        continue;
                    };
                    let mut entry = begin(first, LOCAL_FIELDS);
                    entry.insert("source".into(), json!(folder));
                    entry.insert("profile".into(), json!(profile));
                    entry.insert("site".into(), json!(site));
                    entry.insert("name".into(), json!(name));
                    match local_text(value) {
                        Some(text) => {
                            let (given, length) = cut(&text);
                            entry.insert("value".into(), json!(given));
                            entry.insert("value_length".into(), json!(length));
                        }
                        None => {
                            entry.insert(
                                "error".into(),
                                json!("the value does not begin as one of this store does"),
                            );
                        }
                    }
                    entry.insert("record_state".into(), json!(state_of(age, removed)));
                    entry.insert("sequence".into(), json!(sequence));
                    entry.insert(
                        "site_last_written".into(),
                        json!(times.and_then(|times| times[0].1)),
                    );
                    entry.insert(
                        "site_last_accessed".into(),
                        json!(times.and_then(|times| times[1].1)),
                    );
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------- browser_indexeddb

pub struct BrowserIndexedDb;

/// The origin a store is for, from its folder's name: the scheme, the
/// host and the port with `_` between, and a port of 0 for the usual one.
fn site_of(folder: &str) -> Option<String> {
    let name = folder.rsplit(['\\', '/']).next()?;
    let name = &name[..name.to_ascii_lowercase().find(".indexeddb")?];
    let (scheme, rest) = name.split_once('_')?;
    let (host, port) = rest.rsplit_once('_')?;
    Some(match port {
        "0" => format!("{scheme}://{host}"),
        _ => format!("{scheme}://{host}:{port}"),
    })
}

impl Parser for BrowserIndexedDb {
    fn artifact_id(&self) -> &'static str {
        "browser_indexeddb"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        INDEXED_FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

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
        // The files of each store, and each value's own file.
        let mut folders: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut own: BTreeMap<(String, u64, u64), usize> = BTreeMap::new();
        for (number, source) in sources.iter().enumerate() {
            let parts = parts(&source.original_path);
            if let Some(found) = own_file(&source.original_path) {
                own.insert(found, number);
            } else if let Some(store) = common(&parts[..parts.len() - 1], ".leveldb") {
                if leveldb::kind(&source.original_path).is_some() {
                    folders.entry(store).or_default().push(number);
                }
            }
        }
        let (mut sites, mut records, mut unread) = (0u64, 0u64, 0u64);
        for (folder, files) in folders {
            let mut store = Store::default();
            let mut failed = Vec::new();
            read_store(
                sources,
                &files,
                INDEXED_FIELDS,
                (&folder, "IndexedDB"),
                &mut |record, file| store.take(record, file),
                &mut failed,
            );
            unread += failed.len() as u64;
            for entry in failed {
                sink(entry)?;
            }
            sites += 1;
            let first = &sources[files[0]];
            let within = folder_of(&first.original_path);
            let mut shared = begin(first, INDEXED_FIELDS);
            shared.insert("source".into(), json!(within));
            shared.insert(
                "profile".into(),
                json!(profile_of(&first.original_path, "IndexedDB")),
            );
            shared.insert("site".into(), json!(site_of(within)));
            for (at, versions) in &store.records {
                let mut versions: Vec<&Version> = versions.iter().collect();
                ordered(&mut versions, |version| version.sequence);
                let removed = versions
                    .first()
                    .is_some_and(|latest| latest.value.is_none());
                for (age, version) in versions.iter().enumerate() {
                    let Some(value) = &version.value else {
                        continue;
                    };
                    let mut entry = shared.clone();
                    entry.insert(
                        "database".into(),
                        match store.databases.get(&at.0) {
                            Some((_, name)) => json!(name),
                            None => json!(at.0),
                        },
                    );
                    entry.insert(
                        "object_store".into(),
                        match store.stores.get(&(at.0, at.1)) {
                            Some((_, name)) => json!(name),
                            None => json!(at.1),
                        },
                    );
                    entry.insert(
                        "record_key".into(),
                        record_key(&at.2, &mut 0).unwrap_or(Value::Null),
                    );
                    entry.insert("record_state".into(), json!(state_of(age, removed)));
                    entry.insert("sequence".into(), json!(version.sequence));
                    let read = match record_value(value) {
                        RecordValue::Read(read) => Ok(read),
                        RecordValue::Unread(e) => Err(format!("not read: {}", e.0)),
                        RecordValue::InFile { place, .. } => from_own_file(
                            &store,
                            at,
                            version.sequence,
                            place,
                            &folder,
                            &own,
                            sources,
                        )
                        .map(|(file, read)| {
                            entry.insert("value_file".into(), json!(file));
                            read
                        }),
                    };
                    match read {
                        Ok(read) => give_value(&mut entry, read),
                        Err(reason) => {
                            entry.insert("error".into(), json!(reason));
                        }
                    }
                    records += 1;
                    sink(Value::Object(entry))?;
                }
            }
        }
        Ok(json!({"sites": sites, "records": records, "not_read": unread}))
    }
}

/// Puts a record's value in its entry: whole where it is short enough,
/// and as cut text where it is not.
fn give_value(entry: &mut Map<String, Value>, read: Value) {
    let text = match &read {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let (given, length) = cut(&text);
    entry.insert("value_length".into(), json!(length));
    let whole = given.len() == text.len();
    entry.insert("value_cut".into(), json!(!whole));
    entry.insert("value".into(), if whole { read } else { json!(given) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leveldb::made_up::{log, varint as written_varint};
    use crate::web_storage::made_up::{key, name, record, text_key, wide};

    /// A name or value of `Local Storage`, one byte a character.
    fn narrow(text: &str) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend(text.bytes());
        bytes
    }

    fn item(site: &str, name: &str) -> Vec<u8> {
        let mut bytes = format!("_{site}\0").into_bytes();
        bytes.extend(narrow(name));
        bytes
    }

    #[test]
    fn each_writing_of_a_value_with_when_its_site_last_wrote() {
        let site = "https://mail.example";
        // 2026-03-04 09:10:11 UTC, as microseconds since 1601.
        let micros: u64 = (1_772_615_411_000 + 11_644_473_600_000) * 1000;
        let mut about = vec![8];
        about.extend(written_varint(micros));
        about.extend([0x10, 0x40]);
        let mut wide_value = vec![0];
        wide_value.extend(wide("caf\u{e9}", false));
        let long = narrow(&"x".repeat(MOST + 5));
        let records: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![
            (item(site, "account"), Some(narrow("ada@mail.example"))),
            (item(site, "draft"), Some(narrow("first words"))),
            (item(site, "draft"), Some(wide_value)),
            (item(site, "token"), Some(narrow("made-up"))),
            (item(site, "token"), None),
            (item(site, "long"), Some(long)),
            (format!("META:{site}").into_bytes(), Some(about.clone())),
            (format!("METAACCESS:{site}").into_bytes(), Some(about)),
            (b"VERSION".to_vec(), Some(b"1".to_vec())),
        ];
        let borrowed: Vec<(&[u8], Option<&[u8]>)> = records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_deref()))
            .collect();
        let entries = BrowserLocalStorage
            .parse(&[
                SourceFile::from_bytes(
                    "/home/ada/.config/google-chrome/Profile 2/Local Storage/leveldb/000003.log",
                    log(1, &borrowed),
                ),
                SourceFile::from_bytes(
                    "/home/ada/.config/google-chrome/Profile 2/Local Storage/leveldb/CURRENT",
                    b"MANIFEST-000002\n".to_vec(),
                ),
            ])
            .unwrap();
        let by = |name: &str, state: &str| {
            entries
                .iter()
                .find(|e| e["name"] == name && e["record_state"] == state)
                .unwrap_or_else(|| panic!("{name} {state}: {entries:#?}"))
        };
        assert_eq!(entries.len(), 5, "{entries:#?}");
        let account = by("account", "in force");
        assert_eq!(account["browser"], "chrome");
        assert_eq!(account["profile"], "Profile 2");
        assert_eq!(account["username"], "ada");
        assert_eq!(account["site"], site);
        assert_eq!(account["value"], "ada@mail.example");
        assert_eq!(account["value_length"], 16);
        assert_eq!(account["site_last_written"], 1_772_615_411_000_i64);
        assert_eq!(account["site_last_accessed"], 1_772_615_411_000_i64);
        assert_eq!(by("draft", "in force")["value"], "caf\u{e9}");
        assert_eq!(by("draft", "replaced")["value"], "first words");
        // What was taken away is still given, and said to be.
        assert_eq!(by("token", "removed")["value"], "made-up");
        let long = by("long", "in force");
        assert_eq!(long["value"].as_str().unwrap().len(), MOST);
        assert_eq!(long["value_length"], MOST + 5);
    }

    #[test]
    fn each_record_of_each_object_store_by_name() {
        let folder = "/home/ada/.config/BraveSoftware/Brave-Browser/Default/IndexedDB/https_notes.example_8443.indexeddb.leveldb";
        let note = json!({"title": "Plan", "body": "meet at noon", "pinned": true});
        let long = json!({"body": "y".repeat(MOST)});
        let records: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![
            (key(1, 0, 0, &[1]), Some(name("notes-db"))),
            (key(1, 0, 0, &[50, 1, 0]), Some(name("notes"))),
            (key(1, 1, 1, &text_key("n-1")), Some(record(&json!("old")))),
            (key(1, 1, 1, &text_key("n-1")), Some(record(&note))),
            (key(1, 1, 1, &text_key("n-2")), Some(record(&long))),
            (key(1, 2, 1, &text_key("k")), Some(record(&json!(7)))),
        ];
        let borrowed: Vec<(&[u8], Option<&[u8]>)> = records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_deref()))
            .collect();
        let sources = [SourceFile::from_bytes(
            format!("{folder}/000003.log"),
            log(1, &borrowed),
        )];
        let mut entries = Vec::new();
        let summary = BrowserIndexedDb
            .parse_each(&sources, &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        assert_eq!(summary, json!({"sites": 1, "records": 4, "not_read": 0}));
        let now = entries
            .iter()
            .find(|e| e["record_key"] == "n-1" && e["record_state"] == "in force")
            .unwrap();
        assert_eq!(now["browser"], "brave");
        assert_eq!(now["profile"], "Default");
        assert_eq!(now["site"], "https://notes.example:8443");
        assert_eq!(now["source"], folder);
        assert_eq!(now["database"], "notes-db");
        assert_eq!(now["object_store"], "notes");
        assert_eq!(now["value"], note);
        assert_eq!(now["value_cut"], false);
        let before = entries
            .iter()
            .find(|e| e["record_key"] == "n-1" && e["record_state"] == "replaced")
            .unwrap();
        assert_eq!(before["value"], "old");
        let long = entries.iter().find(|e| e["record_key"] == "n-2").unwrap();
        assert_eq!(long["value_cut"], true);
        assert_eq!(long["value"].as_str().unwrap().len(), MOST);
        // An object store the store does not name is given by its number.
        let other = entries.iter().find(|e| e["record_key"] == "k").unwrap();
        assert_eq!(other["object_store"], 2);
        assert_eq!(other["value"], 7);
        assert_eq!(
            site_of("C:\\Users\\ada\\IndexedDB\\chrome-extension_abcdefgh_0.indexeddb.leveldb"),
            Some("chrome-extension://abcdefgh".into())
        );
    }
}
