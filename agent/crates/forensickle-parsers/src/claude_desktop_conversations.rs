//! The conversations the Claude desktop app keeps a copy of on the
//! machine.
//!
//! The app is a browser engine in a window, and its ordinary
//! conversations are kept by the service. So that one opens quickly, the
//! app keeps a copy of each conversation it has shown in the engine's
//! `IndexedDB` store for the service's site (see `web_storage`, and
//! `leveldb` for the files of a store). Two object stores of one
//! database hold them: `trees`, a record a conversation with its
//! messages inside, and `meta`, a record a conversation that says what
//! is cached, when it was last opened, and of a conversation that was
//! deleted, when. The names and the layout are the app's own, are not
//! published, and were read off one install (2026-12-10), so this
//! artifact is experimental. A record of either store that is not laid
//! out as expected is given whole, under `other`, with an `error`.
//!
//! A store never changes a record in place: a newer copy of a
//! conversation is a new record, and the one before it stays in the
//! store's files until the store tidies itself. Those are read too, so
//! a message that was edited or removed since may still be here. To
//! keep what is given readable, a record that was replaced or removed
//! gives only what a later record of the same conversation does not hold
//! word for word.
//!
//! A long conversation is not in the store's own files but in a file of
//! its own under the folder beside the store (`<site>.indexeddb.blob`),
//! which the definition names too. The file of a record that was
//! replaced is deleted by the engine, so of such a record there is
//! often only the note that it was there.
//!
//! On the install it was read off, every conversation in force was read
//! (a third of them from files of their own), and records still in the
//! files gave messages of conversations that had since been deleted.
//!
//! `claude_desktop_cached_conversations`: an entry for each record of
//! `meta`, for each record of `trees`, and for each message of one.
//!   record              `conversation` (a record of `meta`), `tree` (a
//!                       record of `trees`, without its messages) or
//!                       `message`; nothing for a file of the store that
//!                       could not be read, which has its `error`
//!   conversation_id, account_id, organization_id, product
//!   model, tree_kind    of a tree and its messages: the model the
//!                       conversation was set to, where the app noted
//!                       it, and what kind of conversation it is
//!   message_count, approx_bytes
//!                       as the app counted them
//!   conversation_updated, fetched, written
//!                       when the conversation last changed at the
//!                       service, when the app fetched this copy and
//!                       when it stored it
//!   last_opened, deleted, tombstone
//!                       of a conversation: when it was last opened in
//!                       the app, and where the app recorded that it was
//!                       deleted, when, with the mark it left
//!   message_id, parent_message_id, sender, index, created, updated,
//!   stop_reason         of a message
//!   text, thinking      the text parts of a message's content, and the
//!                       reasoning parts, each joined by a line break.
//!                       The app was seen to cache a reasoning part with
//!                       its title and summaries and without its words;
//!                       those are in `content`
//!   tools               the names of the tools the message called
//!   file_names          the names of the files attached to it
//!   content             the message's content, as stored: every part,
//!                       with what a tool was given and what it returned
//!   other               whatever else the record or the message holds,
//!                       as stored
//!   database, object_store, record_key
//!                       where in the store the record is: the
//!                       database by its name, or by its number where
//!                       the store's files hold no name for it
//!   sequence            the order the record was written in, across the
//!                       store: of two records, the higher is the later
//!   record_state        `in force`, `replaced` (a later record of the
//!                       same key is in the files) or `removed` (the
//!                       latest record of the key removes it)
//!   value_file          the file the record's value was read from,
//!                       where it has one of its own
//!
//! `source` is the file of the store the record is in.

use std::collections::{BTreeMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ai_tools::{blank, put, time_of};
use crate::leveldb;
use crate::web_storage::{
    file_numbers, file_value, held, little, place, record_key, record_value, utf16, Held,
    RecordValue,
};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: [&str; 38] = [
    "source",
    "username",
    "user_sid",
    "record",
    "conversation_id",
    "account_id",
    "organization_id",
    "product",
    "model",
    "tree_kind",
    "message_count",
    "approx_bytes",
    "conversation_updated",
    "fetched",
    "written",
    "last_opened",
    "deleted",
    "tombstone",
    "message_id",
    "parent_message_id",
    "sender",
    "index",
    "created",
    "updated",
    "stop_reason",
    "text",
    "thinking",
    "tools",
    "file_names",
    "content",
    "other",
    "database",
    "object_store",
    "record_key",
    "sequence",
    "record_state",
    "value_file",
    "error",
];

/// What a record of either object store holds at its top, and under
/// what name it is given: as stored, or as a time.
const AS_STORED: [(&str, &str); 7] = [
    ("conversationUuid", "conversation_id"),
    ("accountUuid", "account_id"),
    ("orgUuid", "organization_id"),
    ("product", "product"),
    ("messageCount", "message_count"),
    ("approxBytes", "approx_bytes"),
    ("tombstone", "tombstone"),
];
const TIMES: [(&str, &str); 5] = [
    ("conversationUpdatedAt", "conversation_updated"),
    ("fetchedAt", "fetched"),
    ("writtenAt", "written"),
    ("lastOpenedAt", "last_opened"),
    ("deletedAt", "deleted"),
];

type Entry = Map<String, Value>;

/// One writing of a record: what it was given, or nothing where it was
/// removed, and which of the sources it is in.
pub(crate) struct Version {
    pub(crate) value: Option<Vec<u8>>,
    pub(crate) sequence: u64,
    pub(crate) file: usize,
}

/// A database, an object store of it and a record's own key.
pub(crate) type At = (u64, u64, Vec<u8>);

/// What the files of one `IndexedDB` store hold.
#[derive(Default)]
pub(crate) struct Store {
    /// The latest name of each database and each object store.
    pub(crate) databases: BTreeMap<u64, (u64, String)>,
    pub(crate) stores: BTreeMap<(u64, u64), (u64, String)>,
    pub(crate) records: BTreeMap<At, Vec<Version>>,
    /// The numbers of the files a record's value has of its own, at
    /// each writing of the list.
    pub(crate) files: BTreeMap<At, Vec<(u64, Vec<u64>)>>,
}

impl Store {
    pub(crate) fn take(&mut self, record: leveldb::Record, file: usize) {
        let Some(at) = place(&record.key) else {
            return;
        };
        let named = |value: &Option<Vec<u8>>| value.as_deref().map(|name| utf16(name, true));
        match held(&at) {
            Held::DatabaseName => {
                if let Some(name) = named(&record.value) {
                    let known = self.databases.entry(at.database).or_default();
                    if record.sequence >= known.0 {
                        *known = (record.sequence, name);
                    }
                }
            }
            Held::DatabaseNamed { name } => {
                if let Some(number) = &record.value {
                    let known = self.databases.entry(little(number)).or_default();
                    if record.sequence >= known.0 {
                        *known = (record.sequence, name);
                    }
                }
            }
            Held::StoreName { store } => {
                if let Some(name) = named(&record.value) {
                    let known = self.stores.entry((at.database, store)).or_default();
                    if record.sequence >= known.0 {
                        *known = (record.sequence, name);
                    }
                }
            }
            Held::Record { key } => self
                .records
                .entry((at.database, at.store, key.to_vec()))
                .or_default()
                .push(Version {
                    value: record.value,
                    sequence: record.sequence,
                    file,
                }),
            Held::Files { key } => {
                if let Some(list) = &record.value {
                    self.files
                        .entry((at.database, at.store, key.to_vec()))
                        .or_default()
                        .push((record.sequence, file_numbers(list)));
                }
            }
            Held::Index | Held::Other => {}
        }
    }
}

pub(crate) fn parts(path: &str) -> Vec<&str> {
    path.split(['\\', '/']).collect()
}

/// The folder a store is in without its last word, in small letters:
/// what a store (`<site>.indexeddb.leveldb`) and the folder of its
/// values' own files (`<site>.indexeddb.blob`) have in common.
pub(crate) fn common(folders: &[&str], ending: &str) -> Option<String> {
    let whole = folders.join("\\").to_ascii_lowercase();
    whole
        .strip_suffix(ending)
        .filter(|rest| rest.ends_with(".indexeddb"))
        .map(str::to_string)
}

/// A value's own file: which store it belongs to, which database, and
/// its number. The file is three folders down: the database, two digits
/// of the number, and the number, the database and the number in
/// hexadecimal.
pub(crate) fn own_file(path: &str) -> Option<(String, u64, u64)> {
    let parts = parts(path);
    let at = parts
        .iter()
        .position(|part| part.to_ascii_lowercase().ends_with(".indexeddb.blob"))?;
    let below = &parts[at + 1..];
    if below.len() < 2 {
        return None;
    }
    Some((
        common(&parts[..=at], ".blob")?,
        u64::from_str_radix(below[0], 16).ok()?,
        u64::from_str_radix(below[below.len() - 1], 16).ok()?,
    ))
}

/// Moves what a record holds at its top into the entry.
fn top(entry: &mut Entry, held: &mut Entry) {
    for (stored, field) in AS_STORED {
        if let Some(value) = held.remove(stored) {
            put(entry, field, value);
        }
    }
    for (stored, field) in TIMES {
        if let Some(value) = held.remove(stored) {
            put(entry, field, json!(time_of(&value)));
        }
    }
}

/// Adds a value to a list of the distinct ones seen, in the order seen.
fn note(seen: &mut Vec<String>, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        if !seen.iter().any(|known| known == value) {
            seen.push(value.to_string());
        }
    }
}

/// Fills an entry from a message, which is taken apart for it.
fn message(entry: &mut Entry, mut held: Entry) {
    for (stored, field) in [
        ("uuid", "message_id"),
        ("parent_message_uuid", "parent_message_id"),
        ("sender", "sender"),
        ("index", "index"),
        ("stop_reason", "stop_reason"),
    ] {
        if let Some(value) = held.remove(stored) {
            put(entry, field, value);
        }
    }
    for (stored, field) in [("created_at", "created"), ("updated_at", "updated")] {
        if let Some(value) = held.remove(stored) {
            put(entry, field, json!(time_of(&value)));
        }
    }
    let mut names = Vec::new();
    for list in ["files_v2", "files", "attachments"] {
        for file in held
            .get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            note(&mut names, file.get("file_name").and_then(Value::as_str));
        }
    }
    if !names.is_empty() {
        put(entry, "file_names", json!(names));
    }
    if let Some(content) = held.remove("content") {
        let (mut text, mut thinking, mut tools) = (Vec::new(), Vec::new(), Vec::new());
        for part in content.as_array().into_iter().flatten() {
            let of = |name: &str| part.get(name).and_then(Value::as_str);
            match of("type") {
                Some("text") => text.extend(of("text").filter(|t| !t.is_empty())),
                Some("thinking") => thinking.extend(of("thinking").filter(|t| !t.is_empty())),
                Some("tool_use") => note(&mut tools, of("name")),
                _ => {}
            }
        }
        if !text.is_empty() {
            put(entry, "text", json!(text.join("\n")));
        }
        if !thinking.is_empty() {
            put(entry, "thinking", json!(thinking.join("\n")));
        }
        if !tools.is_empty() {
            put(entry, "tools", json!(tools));
        }
        put(entry, "content", content);
    }
    if !held.is_empty() {
        put(entry, "other", Value::Object(held));
    }
}

const SHAPE: &str = "not laid out as a cached conversation is";

pub struct ClaudeDesktopCachedConversations;

impl Parser for ClaudeDesktopCachedConversations {
    fn artifact_id(&self) -> &'static str {
        "claude_desktop_cached_conversations"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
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

        let mut entries = Vec::new();
        for (folder, files) in folders {
            let mut store = Store::default();
            for file in files {
                let source = &sources[file];
                let Some(kind) = leveldb::kind(&source.original_path) else {
                    continue;
                };
                let read = crate::lnk::bytes_of(source)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        leveldb::records(&bytes, kind, &mut |record| store.take(record, file))
                            .map_err(|e| format!("not read to its end: {}", e.0))
                    });
                if let Err(reason) = read {
                    let mut entry = blank(source, &FIELDS);
                    put(&mut entry, "error", json!(reason));
                    entries.push(Value::Object(entry));
                }
            }
            give(&store, &folder, &own, sources, &mut entries);
        }
        Ok(entries)
    }
}

/// The value of a record that is in a file of its own: the file, and
/// what it holds.
pub(crate) fn from_own_file(
    store: &Store,
    at: &At,
    sequence: u64,
    place: u64,
    folder: &str,
    own: &BTreeMap<(String, u64, u64), usize>,
    sources: &[SourceFile],
) -> Result<(String, Value), String> {
    // The record's list of files written nearest to the record itself.
    let number = store
        .files
        .get(at)
        .and_then(|lists| {
            lists
                .iter()
                .min_by_key(|(written, _)| written.abs_diff(sequence))
        })
        .and_then(|(_, numbers)| numbers.get(usize::try_from(place).ok()?))
        .ok_or("the value is in a file of its own, and the store does not say which")?;
    let file = own
        .get(&(folder.to_string(), at.0, *number))
        .map(|file| &sources[*file])
        .ok_or_else(|| {
            format!(
                "the value is in a file of its own (number {number:x} of database {:x}), which is not there",
                at.0
            )
        })?;
    let bytes = crate::lnk::bytes_of(file).map_err(|e| e.to_string())?;
    let value =
        file_value(&bytes).map_err(|e| format!("{}: not read: {}", file.original_path, e.0))?;
    Ok((file.original_path.clone(), value))
}

fn give(
    store: &Store,
    folder: &str,
    own: &BTreeMap<(String, u64, u64), usize>,
    sources: &[SourceFile],
    entries: &mut Vec<Value>,
) {
    for (at, versions) in &store.records {
        let name = store
            .stores
            .get(&(at.0, at.1))
            .map(|(_, name)| name.as_str());
        let kind = match name {
            Some("meta") => "conversation",
            Some("trees") => "tree",
            _ => continue,
        };
        // The latest first. A record still in the log and already in a
        // table is one record.
        let mut versions: Vec<&Version> = versions.iter().collect();
        versions.sort_by_key(|version| std::cmp::Reverse(version.sequence));
        versions.dedup_by_key(|version| version.sequence);
        let removed = versions
            .first()
            .is_some_and(|latest| latest.value.is_none());
        // What a later record of this key has given, as it was written.
        let mut given: HashSet<String> = HashSet::new();
        for (age, version) in versions.iter().enumerate() {
            let Some(value) = &version.value else {
                continue;
            };
            let mut entry = blank(&sources[version.file], &FIELDS);
            put(&mut entry, "record", json!(kind));
            put(
                &mut entry,
                "database",
                // Its name, or its number where the store holds no name.
                match store.databases.get(&at.0) {
                    Some((_, name)) => json!(name),
                    None => json!(at.0),
                },
            );
            put(&mut entry, "object_store", json!(name));
            put(
                &mut entry,
                "record_key",
                record_key(&at.2, &mut 0).unwrap_or(Value::Null),
            );
            put(&mut entry, "sequence", json!(version.sequence));
            let state = match (age, removed) {
                (0, _) => "in force",
                (_, true) => "removed",
                (_, false) => "replaced",
            };
            put(&mut entry, "record_state", json!(state));

            let read = match record_value(value) {
                RecordValue::Read(read) => Ok(read),
                RecordValue::Unread(e) => Err(format!("not read: {}", e.0)),
                RecordValue::InFile { place, .. } => {
                    from_own_file(store, at, version.sequence, place, folder, own, sources).map(
                        |(file, read)| {
                            put(&mut entry, "value_file", json!(file));
                            read
                        },
                    )
                }
            };
            let mut held = match read {
                Ok(Value::Object(held)) if held.contains_key("conversationUuid") => held,
                Ok(other) => {
                    put(&mut entry, "other", other);
                    put(&mut entry, "error", json!(SHAPE));
                    entries.push(Value::Object(entry));
                    continue;
                }
                Err(reason) => {
                    put(&mut entry, "error", json!(reason));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            top(&mut entry, &mut held);

            // The messages are taken out of a tree, each for an entry of
            // its own.
            let mut messages = Vec::new();
            if kind == "tree" {
                if let Some(Value::Object(tree)) = held.get_mut("tree") {
                    match tree.remove("messages") {
                        Some(Value::Array(list)) => messages = list,
                        Some(other) => {
                            tree.insert("messages".into(), other);
                            put(&mut entry, "error", json!(SHAPE));
                        }
                        None => {}
                    }
                    for (stored, field) in [("kind", "tree_kind")] {
                        if let Some(value) = tree.get(stored) {
                            put(&mut entry, field, value.clone());
                        }
                    }
                    if let Some(model) = tree.get("facts").and_then(|facts| facts.get("model")) {
                        put(&mut entry, "model", model.clone());
                    }
                }
            }
            // What every message of the tree is given with.
            let shared = entry.clone();
            if !held.is_empty() {
                put(&mut entry, "other", Value::Object(held));
            }
            let written = |entry: &Entry| {
                // Without where and when the record was written: the
                // same words in a later record are the same.
                let mut what = entry.clone();
                for field in ["source", "sequence", "record_state", "value_file"] {
                    what.remove(field);
                }
                Value::Object(what).to_string()
            };
            if given.insert(written(&entry)) {
                entries.push(Value::Object(entry));
            }
            for held in messages {
                let mut entry = shared.clone();
                put(&mut entry, "record", json!("message"));
                // A message is the same where it holds the same, whatever
                // the tree around it says.
                let same = format!("message {held}");
                match held {
                    Value::Object(held) => message(&mut entry, held),
                    other => {
                        put(&mut entry, "other", other);
                        put(&mut entry, "error", json!(SHAPE));
                    }
                }
                if given.insert(same) {
                    entries.push(Value::Object(entry));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leveldb::made_up::{log, table};
    use crate::web_storage::made_up::{files, in_file, key, name, record, text_key, wide, written};

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const STORE: &str = "C:\\Users\\ada\\AppData\\Local\\Claude-Data\\app\\IndexedDB\\https_example.com_0.indexeddb";

    fn said(id: &str, text: &str, sender: &str, index: u64) -> Value {
        json!({
            "uuid": id, "parent_message_uuid": "m-0", "sender": sender, "index": index,
            "created_at": "2024-03-01T10:20:30.250Z", "updated_at": "2024-03-01T10:20:31.250Z",
            "stop_reason": null, "attachments": [], "rowKey": id,
            "files_v2": [{"file_name": "notes.txt", "file_kind": "document"}],
            "content": [
                {"type": "thinking", "thinking": "a made-up thought"},
                {"type": "text", "text": text},
                {"type": "tool_use", "name": "search", "input": {"query": "made up"}},
                {"type": "tool_result", "name": "search", "content": "found"},
                {"type": "text", "text": "and more"},
            ],
        })
    }

    fn tree(conversation: &str, fetched: i64, messages: Value) -> Value {
        json!({
            "conversationUuid": conversation, "accountUuid": "account-1", "orgUuid": "org-1",
            "product": "web", "messageCount": 2, "approxBytes": 900,
            "conversationUpdatedAt": WHEN, "fetchedAt": fetched, "writtenAt": fetched + 1,
            "sessionMarker": "marker", "v": "1",
            "tree": {"conversationUuid": conversation, "kind": "chat", "v": 3,
                     "facts": {"model": "made-up-model", "panel": false},
                     "messages": messages},
        })
    }

    fn cached(conversation: &str) -> Value {
        json!({
            "conversationUuid": conversation, "accountUuid": "account-1", "orgUuid": "org-1",
            "product": "web", "messageCount": 2, "approxBytes": 900,
            "conversationUpdatedAt": WHEN, "fetchedAt": WHEN + 5, "writtenAt": WHEN + 6,
            "lastOpenedAt": WHEN + 7, "treeV": 3, "clearedByRule": 0, "v": "1",
        })
    }

    /// The record of database 0 that gives a database's name its number.
    fn named_database(name: &str) -> Vec<u8> {
        let mut rest = vec![201];
        for text in ["https_example.com_0", name] {
            rest.push(text.len() as u8);
            rest.extend(wide(text, true));
        }
        key(0, 0, 0, &rest)
    }

    /// A store of two files, and the file of one long conversation.
    fn store() -> Vec<SourceFile> {
        let at = |object_store: u8, index: u8, id: &str| key(8, object_store, index, &text_key(id));
        let before = tree(
            "c-1",
            WHEN,
            json!([
                said("m-1", "first", "human", 0),
                said("m-2", "an answer since changed", "assistant", 1)
            ]),
        );
        let now = tree(
            "c-1",
            WHEN + 5,
            json!([
                said("m-1", "first", "human", 0),
                said("m-2", "the answer", "assistant", 1)
            ]),
        );
        let long = tree(
            "c-3",
            WHEN + 5,
            json!([said("m-9", "a long one", "human", 0)]),
        );
        let long = written(&long);

        let older = [
            (at(2, 1, "c-1"), 5, record(&before)),
            (at(1, 1, "c-2"), 6, record(&cached("c-2"))),
        ];
        let older: Vec<crate::leveldb::made_up::Row<'_>> = older
            .iter()
            .map(|(key, sequence, value)| (&key[..], *sequence, Some(&value[..])))
            .collect();

        let newer = [
            (named_database("conversation-cache"), Some(vec![8])),
            (key(8, 0, 0, &[50, 1, 0]), Some(name("meta"))),
            (key(8, 0, 0, &[50, 2, 0]), Some(name("trees"))),
            (key(8, 0, 0, &[50, 3, 0]), Some(name("drafts"))),
            (at(1, 1, "c-1"), Some(record(&cached("c-1")))),
            (at(2, 1, "c-1"), Some(record(&now))),
            (
                at(1, 1, "c-3"),
                Some(record(&json!({
                    "conversationUuid": "c-3", "accountUuid": "account-1", "orgUuid": "org-1",
                    "lastOpenedAt": WHEN, "deletedAt": WHEN + 9, "tombstone": true,
                }))),
            ),
            (at(2, 1, "c-3"), Some(in_file(long.len() as u64))),
            (at(2, 3, "c-3"), Some(files(300, long.len() as u64))),
            (at(1, 1, "c-2"), None),
            // Another object store's record, and one of `trees` that is
            // something else.
            (at(3, 1, "d-1"), Some(record(&json!({"text": "a draft"})))),
            (at(2, 1, "odd"), Some(record(&json!([1, 2])))),
        ];
        let newer: Vec<(&[u8], Option<&[u8]>)> = newer
            .iter()
            .map(|(key, value)| (&key[..], value.as_deref()))
            .collect();

        vec![
            SourceFile::from_bytes(format!("{STORE}.leveldb\\000005.ldb"), table(&older, true)),
            SourceFile::from_bytes(format!("{STORE}.leveldb\\000003.log"), log(10, &newer)),
            SourceFile::from_bytes(format!("{STORE}.leveldb\\000007.ldb"), b"short".to_vec()),
            SourceFile::from_bytes(format!("{STORE}.leveldb\\MANIFEST-000001"), b"x".to_vec()),
            SourceFile::from_bytes(format!("{STORE}.blob\\8\\01\\12c"), long),
        ]
    }

    #[test]
    fn cached_conversations_are_given_with_what_was_replaced_and_removed() {
        let entries = ClaudeDesktopCachedConversations.parse(&store()).unwrap();
        crate::assert_declared_fields("claude_desktop_cached_conversations", &FIELDS, &entries);
        let brief: Vec<String> = entries
            .iter()
            .map(|e| {
                format!(
                    "{} {} {} {}",
                    e["record"].as_str().unwrap_or("-"),
                    e["record_key"].as_str().unwrap_or("-"),
                    e["message_id"].as_str().unwrap_or("-"),
                    e["record_state"].as_str().unwrap_or("-"),
                )
            })
            .collect();
        assert_eq!(
            brief,
            [
                "- - - -",
                "conversation c-1 - in force",
                "conversation c-2 - removed",
                "conversation c-3 - in force",
                "tree c-1 - in force",
                "message c-1 m-1 in force",
                "message c-1 m-2 in force",
                // What was replaced gives its own record and the message
                // that has changed since, and not the one that has not.
                "tree c-1 - replaced",
                "message c-1 m-2 replaced",
                "tree c-3 - in force",
                "message c-3 m-9 in force",
                "tree odd - in force",
            ]
        );

        // A file of the store that cannot be read says so.
        assert!(entries[0]["source"]
            .as_str()
            .unwrap()
            .ends_with("000007.ldb"));
        assert!(entries[0]["error"].as_str().unwrap().contains("too short"));

        let conversation = &entries[1];
        assert_eq!(conversation["username"], "ada");
        assert!(conversation["source"]
            .as_str()
            .unwrap()
            .ends_with("000003.log"));
        assert_eq!(conversation["database"], "conversation-cache");
        assert_eq!(conversation["object_store"], "meta");
        assert_eq!(conversation["conversation_id"], "c-1");
        assert_eq!(conversation["account_id"], "account-1");
        assert_eq!(conversation["organization_id"], "org-1");
        assert_eq!(conversation["message_count"], 2);
        assert_eq!(conversation["conversation_updated"], WHEN);
        assert_eq!(conversation["fetched"], WHEN + 5);
        assert_eq!(conversation["written"], WHEN + 6);
        assert_eq!(conversation["last_opened"], WHEN + 7);
        assert_eq!(conversation["sequence"], 14);
        assert_eq!(
            conversation["other"],
            json!({"treeV": 3, "clearedByRule": 0, "v": "1"})
        );
        assert!(entries[2]["source"]
            .as_str()
            .unwrap()
            .ends_with("000005.ldb"));
        assert_eq!(entries[2]["sequence"], 6);
        assert_eq!(entries[3]["deleted"], WHEN + 9);
        assert_eq!(entries[3]["tombstone"], true);
        assert_eq!(entries[3]["message_count"], Value::Null);

        let kept = &entries[4];
        assert_eq!(kept["model"], "made-up-model");
        assert_eq!(kept["tree_kind"], "chat");
        assert_eq!(kept["other"]["sessionMarker"], "marker");
        assert_eq!(kept["other"]["tree"]["facts"]["panel"], false);
        assert_eq!(kept["other"]["tree"].get("messages"), None);

        let answer = &entries[6];
        assert_eq!(answer["conversation_id"], "c-1");
        assert_eq!(answer["model"], "made-up-model");
        assert_eq!(answer["fetched"], WHEN + 5);
        assert_eq!(answer["parent_message_id"], "m-0");
        assert_eq!(answer["sender"], "assistant");
        assert_eq!(answer["index"], 1);
        assert_eq!(answer["created"], WHEN);
        assert_eq!(answer["updated"], WHEN + 1000);
        assert_eq!(answer["text"], "the answer\nand more");
        assert_eq!(answer["thinking"], "a made-up thought");
        assert_eq!(answer["tools"], json!(["search"]));
        assert_eq!(answer["file_names"], json!(["notes.txt"]));
        assert_eq!(answer["content"][3]["content"], "found");
        assert_eq!(answer["other"]["rowKey"], "m-2");
        assert_eq!(answer["other"]["files_v2"][0]["file_kind"], "document");
        assert_eq!(entries[8]["text"], "an answer since changed\nand more");
        assert_eq!(entries[8]["fetched"], WHEN);
        assert_eq!(entries[8]["sequence"], 5);

        // The long conversation is read from its own file.
        assert!(entries[9]["value_file"]
            .as_str()
            .unwrap()
            .ends_with(".blob\\8\\01\\12c"));
        assert_eq!(entries[10]["text"], "a long one\nand more");
        assert_eq!(entries[10]["value_file"], entries[9]["value_file"]);

        assert_eq!(entries[11]["other"], json!([1, 2]));
        assert_eq!(entries[11]["error"], SHAPE);
    }

    #[test]
    fn a_value_whose_own_file_is_not_there_is_said_to_be_so() {
        let mut sources = store();
        sources.pop();
        let entries = ClaudeDesktopCachedConversations.parse(&sources).unwrap();
        crate::assert_declared_fields("claude_desktop_cached_conversations", &FIELDS, &entries);
        let long: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record_key"] == "c-3" && e["record"] == "tree")
            .collect();
        assert_eq!(long.len(), 1);
        assert_eq!(
            long[0]["error"],
            "the value is in a file of its own (number 12c of database 8), which is not there"
        );
        assert_eq!(long[0]["conversation_id"], Value::Null);
    }

    #[test]
    fn a_database_the_store_does_not_name_is_given_by_its_number() {
        let records = [
            (key(8, 0, 0, &[50, 1, 0]), name("meta")),
            (key(8, 1, 1, &text_key("c-1")), record(&cached("c-1"))),
        ];
        let records: Vec<(&[u8], Option<&[u8]>)> = records
            .iter()
            .map(|(key, value)| (&key[..], Some(&value[..])))
            .collect();
        let entries = ClaudeDesktopCachedConversations
            .parse(&[SourceFile::from_bytes(
                format!("{STORE}.leveldb\\000003.log"),
                log(1, &records),
            )])
            .unwrap();
        crate::assert_declared_fields("claude_desktop_cached_conversations", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["database"], 8);
        assert_eq!(entries[0]["conversation_id"], "c-1");
    }
}
