//! Ollama: models run on the machine itself, from a terminal or from the
//! app's own window.
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental. Every artifact's entries begin with `source`, `username`
//! and `user_sid` and end with `error`. Times are UTC epoch milliseconds
//! unless said otherwise.
//!
//! `ollama_messages`: each message of each conversation held in the
//! app's window, from `db.sqlite`. A conversation with no message yet has
//! one entry with the message's fields empty. What is typed in a terminal
//! is not here; see `ollama_history`.
//!   chat_id, chat_title, chat_created_at
//!   message_id, role, text, thinking
//!   model, model_cloud, model_ollama_host, stream
//!   created_at, updated_at
//!   created_at_written  when the message was made, as stored
//!   thinking_started_at, thinking_ended_at
//!   tool_result
//!   tool_calls          each call the message made: its type, the
//!                       function, what it was given and what it gave
//!   attachments         each file sent with the message: its name, its
//!                       size and the SHA-256 of what was sent
//!
//! `ollama_settings`: how the app is set, and whose account it is signed
//! in to, from the same database.
//!   device_id, selected_model, models, working_dir, remote
//!   expose              true if the server is set to answer other
//!                       machines
//!   browser, agent, tools, airplane_mode, turbo_enabled,
//!   websearch_enabled, think_enabled, think_level,
//!   auto_update_enabled, context_length, schema_version
//!   account_name, account_email, account_plan, account_cached_at
//!   other               the rest of the row, as stored
//!
//! `ollama_history`: each line typed at Ollama's prompt in a terminal,
//! from `.ollama\history`. The file keeps no times.
//!   line, text
//!
//! `ollama_models`: each model fetched to the machine, from the file
//! kept for it under `.ollama\models`.
//!   store               the folder the file is under
//!   registry, namespace, model, tag
//!                       from where the file is: the site it came from
//!                       and what it is called
//!   schema_version, media_type, config_digest
//!   layers              each part of the model: its kind, its SHA-256
//!                       and its size
//!   total_size          the sizes of the parts added up
//!   created, modified   of the file: when the model was fetched, and
//!                       last fetched again
//!   other               whatever else the file holds, as stored
//!
//! `ollama_logs`: the app's and the server's logs, a line to an entry.
//!   log, line, text
//!   timestamp           of a line that says its time with its zone
//!   time_written        of a line that says its time with none, as
//!                       written
//!   level, origin, message
//!                       of a line written as `level=... source=...
//!                       msg=...`
//!   http_status, duration, client, http_method, http_path
//!                       of a line the server writes for each request
//!                       made of it

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ai_tool_stores::{file_name, log_text, under};
use crate::ai_tools::{blank, put, written_time};
use crate::app_databases::{AppDatabase, Entry, Give};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// A time the app stored: as text with its zone, or as a count of
/// seconds or milliseconds.
pub(crate) fn stored_time(row: &Row<'_>, column: &str) -> Option<i64> {
    match row.cell(column)? {
        Cell::Text(text) => written_time(text.trim()),
        Cell::Integer(count) => crate::epoch::guessed(*count),
        Cell::Real(count) => crate::epoch::guessed_number(*count),
        _ => None,
    }
}

pub(crate) fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|value| value != 0)
}

pub(crate) fn as_stored(row: &Row<'_>, column: &str) -> Value {
    match row.cell(column) {
        Some(Cell::Integer(value)) => json!(value),
        Some(Cell::Real(value)) => json!(value),
        Some(Cell::Text(text)) => json!(text),
        // The column that is the row's own number is stored empty.
        _ => json!(row.integer(column)),
    }
}

const MESSAGE_FIELDS: [&str; 22] = [
    "source",
    "username",
    "user_sid",
    "chat_id",
    "chat_title",
    "chat_created_at",
    "message_id",
    "role",
    "text",
    "thinking",
    "model",
    "model_cloud",
    "model_ollama_host",
    "stream",
    "created_at",
    "updated_at",
    "created_at_written",
    "thinking_started_at",
    "thinking_ended_at",
    "tool_result",
    "tool_calls",
    "attachments",
];

const MESSAGE_FIELDS_WITH_ERROR: [&str; 23] = {
    let mut all = [""; 23];
    let mut at = 0;
    while at < 22 {
        all[at] = MESSAGE_FIELDS[at];
        at += 1;
    }
    all[22] = "error";
    all
};

fn messages(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let mut chats: HashMap<String, (Option<String>, Option<i64>)> = HashMap::new();
    let mut order = Vec::new();
    if database.has_table("chats") {
        database.rows("chats", &mut |_, row| {
            if let Some(id) = row.string("id") {
                order.push(id.clone());
                chats.insert(id, (row.string("title"), stored_time(row, "created_at")));
            }
            Ok(())
        })?;
    }
    let mut calls: HashMap<i64, Vec<Value>> = HashMap::new();
    if database.has_table("tool_calls") {
        database.rows("tool_calls", &mut |_, row| {
            if let Some(message) = row.integer("message_id") {
                calls.entry(message).or_default().push(json!({
                    "type": row.string("type"),
                    "function_name": row.string("function_name"),
                    "function_arguments": row.string("function_arguments"),
                    "function_result": row.string("function_result"),
                }));
            }
            Ok(())
        })?;
    }
    let mut sent: HashMap<i64, Vec<Value>> = HashMap::new();
    if database.has_table("attachments") {
        database.rows("attachments", &mut |_, row| {
            if let Some(message) = row.integer("message_id") {
                let data = match row.cell("data") {
                    Some(Cell::Blob(bytes)) => Some(bytes.as_slice()),
                    Some(Cell::Text(text)) => Some(text.as_bytes()),
                    _ => None,
                };
                let digest = data.map(|bytes| {
                    Sha256::digest(bytes)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                });
                sent.entry(message).or_default().push(json!({
                    "id": row.integer("id"),
                    "filename": row.string("filename"),
                    "size": data.map(<[u8]>::len),
                    "sha256": digest,
                }));
            }
            Ok(())
        })?;
    }
    let put_chat = |entry: &mut Entry, id: &Option<String>| {
        put(entry, "chat_id", json!(id));
        if let Some((title, created)) = id.as_ref().and_then(|id| chats.get(id)) {
            put(entry, "chat_title", json!(title));
            put(entry, "chat_created_at", json!(created));
        }
    };
    let mut spoken = std::collections::HashSet::new();
    database.rows("messages", &mut |_, row| {
        let mut entry = blank();
        let chat = row.string("chat_id");
        put_chat(&mut entry, &chat);
        spoken.extend(chat);
        let id = row.integer("id");
        put(&mut entry, "message_id", json!(id));
        put(&mut entry, "role", json!(row.string("role")));
        put(&mut entry, "text", json!(row.string("content")));
        put(&mut entry, "thinking", json!(row.string("thinking")));
        put(&mut entry, "model", json!(row.string("model_name")));
        put(&mut entry, "model_cloud", json!(flag(row, "model_cloud")));
        put(
            &mut entry,
            "model_ollama_host",
            json!(flag(row, "model_ollama_host")),
        );
        put(&mut entry, "stream", json!(flag(row, "stream")));
        put(
            &mut entry,
            "created_at",
            json!(stored_time(row, "created_at")),
        );
        put(
            &mut entry,
            "updated_at",
            json!(stored_time(row, "updated_at")),
        );
        put(
            &mut entry,
            "created_at_written",
            as_stored(row, "created_at"),
        );
        put(
            &mut entry,
            "thinking_started_at",
            json!(stored_time(row, "thinking_time_start")),
        );
        put(
            &mut entry,
            "thinking_ended_at",
            json!(stored_time(row, "thinking_time_end")),
        );
        put(&mut entry, "tool_result", json!(row.string("tool_result")));
        if let Some(id) = id {
            put(&mut entry, "tool_calls", json!(calls.get(&id)));
            put(&mut entry, "attachments", json!(sent.get(&id)));
        }
        give(entry)
    })?;
    for id in order {
        if !spoken.contains(&id) {
            let mut entry = blank();
            put_chat(&mut entry, &Some(id));
            give(entry)?;
        }
    }
    Ok(())
}

pub static OLLAMA_MESSAGES: AppDatabase = AppDatabase {
    id: "ollama_messages",
    fields: &MESSAGE_FIELDS_WITH_ERROR,
    read: messages,
    streamed: false,
};

const SETTING_FIELDS: [&str; 25] = [
    "source",
    "username",
    "user_sid",
    "device_id",
    "selected_model",
    "models",
    "working_dir",
    "remote",
    "expose",
    "browser",
    "agent",
    "tools",
    "airplane_mode",
    "turbo_enabled",
    "websearch_enabled",
    "think_enabled",
    "think_level",
    "auto_update_enabled",
    "context_length",
    "schema_version",
    "account_name",
    "account_email",
    "account_plan",
    "account_cached_at",
    "other",
];

const SETTING_FIELDS_WITH_ERROR: [&str; 26] = {
    let mut all = [""; 26];
    let mut at = 0;
    while at < 25 {
        all[at] = SETTING_FIELDS[at];
        at += 1;
    }
    all[25] = "error";
    all
};

const SETTING_TEXT: [&str; 6] = [
    "device_id",
    "selected_model",
    "models",
    "working_dir",
    "remote",
    "think_level",
];
const SETTING_FLAGS: [&str; 9] = [
    "expose",
    "browser",
    "agent",
    "tools",
    "airplane_mode",
    "turbo_enabled",
    "websearch_enabled",
    "think_enabled",
    "auto_update_enabled",
];
const SETTING_NUMBERS: [&str; 2] = ["context_length", "schema_version"];

fn settings(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    // Whose account the app is signed in to. There is one row.
    let mut account: Option<[Value; 4]> = None;
    if database.has_table("users") {
        database.rows("users", &mut |_, row| {
            if account.is_none() {
                account = Some([
                    json!(row.string("name")),
                    json!(row.string("email")),
                    json!(row.string("plan")),
                    json!(stored_time(row, "cached_at")),
                ]);
            }
            Ok(())
        })?;
    }
    database.rows("settings", &mut |_, row| {
        let mut entry = blank();
        for column in SETTING_TEXT {
            put(&mut entry, column, json!(row.string(column)));
        }
        for column in SETTING_FLAGS {
            put(&mut entry, column, json!(flag(row, column)));
        }
        for column in SETTING_NUMBERS {
            put(&mut entry, column, as_stored(row, column));
        }
        if let Some([name, email, plan, cached]) = &account {
            put(&mut entry, "account_name", name.clone());
            put(&mut entry, "account_email", email.clone());
            put(&mut entry, "account_plan", plan.clone());
            put(&mut entry, "account_cached_at", cached.clone());
        }
        let mut rest = serde_json::Map::new();
        for column in row.columns() {
            let named = SETTING_TEXT
                .iter()
                .chain(&SETTING_FLAGS)
                .chain(&SETTING_NUMBERS)
                .any(|name| name.eq_ignore_ascii_case(column));
            if !named {
                rest.insert(column.to_string(), as_stored(row, column));
            }
        }
        if !rest.is_empty() {
            put(&mut entry, "other", Value::Object(rest));
        }
        give(entry)
    })
}

pub static OLLAMA_SETTINGS: AppDatabase = AppDatabase {
    id: "ollama_settings",
    fields: &SETTING_FIELDS_WITH_ERROR,
    read: settings,
    streamed: false,
};

const HISTORY_FIELDS: [&str; 6] = ["source", "username", "user_sid", "line", "text", "error"];

pub struct OllamaHistory;

impl Parser for OllamaHistory {
    fn artifact_id(&self) -> &'static str {
        "ollama_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &HISTORY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = match crate::lnk::bytes_of(source) {
                Ok(bytes) => log_text(&bytes),
                Err(e) => {
                    let mut entry = blank(source, &HISTORY_FIELDS);
                    put(&mut entry, "error", json!(e.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            for (index, line) in text.split('\n').enumerate() {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                let mut entry = blank(source, &HISTORY_FIELDS);
                put(&mut entry, "line", json!(index + 1));
                put(&mut entry, "text", json!(line));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const MODEL_FIELDS: [&str; 17] = [
    "source",
    "username",
    "user_sid",
    "store",
    "registry",
    "namespace",
    "model",
    "tag",
    "schema_version",
    "media_type",
    "config_digest",
    "layers",
    "total_size",
    "created",
    "modified",
    "other",
    "error",
];

pub struct OllamaModels;

impl Parser for OllamaModels {
    fn artifact_id(&self) -> &'static str {
        "ollama_models"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &MODEL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &MODEL_FIELDS);
            // `...\models\<store>\<site>\<namespace>\<model>\<tag>`.
            let (_, parts) = under(&source.original_path, "models").unwrap_or_default();
            if let [store, registry, middle @ .., model, tag] = parts.as_slice() {
                put(&mut entry, "store", json!(store));
                put(&mut entry, "registry", json!(registry));
                if !middle.is_empty() {
                    put(&mut entry, "namespace", json!(middle.join("/")));
                }
                put(&mut entry, "model", json!(model));
                put(&mut entry, "tag", json!(tag));
            }
            put(&mut entry, "created", json!(source.created));
            put(&mut entry, "modified", json!(source.modified));
            let read = crate::lnk::bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("not JSON: {e}"))
                });
            match read {
                Err(reason) => put(&mut entry, "error", json!(reason)),
                Ok(Value::Object(mut held)) => {
                    let mut total = 0i64;
                    let mut sized = false;
                    let mut size_of = |part: &Value| {
                        if let Some(size) = part.get("size").and_then(Value::as_i64) {
                            total += size;
                            sized = true;
                        }
                    };
                    if let Some(value) = held.remove("schemaVersion") {
                        put(&mut entry, "schema_version", value);
                    }
                    if let Some(value) = held.remove("mediaType") {
                        put(&mut entry, "media_type", value);
                    }
                    if let Some(config) = held.remove("config") {
                        size_of(&config);
                        put(&mut entry, "config_digest", json!(config.get("digest")));
                    }
                    if let Some(Value::Array(layers)) = held.remove("layers") {
                        let parts: Vec<Value> = layers
                            .iter()
                            .map(|layer| {
                                size_of(layer);
                                json!({
                                    "media_type": layer.get("mediaType"),
                                    "digest": layer.get("digest"),
                                    "size": layer.get("size"),
                                })
                            })
                            .collect();
                        put(&mut entry, "layers", json!(parts));
                    }
                    if sized {
                        put(&mut entry, "total_size", json!(total));
                    }
                    if !held.is_empty() {
                        put(&mut entry, "other", Value::Object(held));
                    }
                }
                Ok(_) => put(&mut entry, "error", json!("not a JSON object")),
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const LOG_FIELDS: [&str; 16] = [
    "source",
    "username",
    "user_sid",
    "log",
    "line",
    "timestamp",
    "time_written",
    "level",
    "origin",
    "message",
    "http_status",
    "duration",
    "client",
    "http_method",
    "http_path",
    "text",
];

const LOG_FIELDS_WITH_ERROR: [&str; 17] = {
    let mut all = [""; 17];
    let mut at = 0;
    while at < 16 {
        all[at] = LOG_FIELDS[at];
        at += 1;
    }
    all[16] = "error";
    all
};

/// The value of `name=` in a line written as `name=value name="two
/// words"`: the first there is. A value in quotes has `\"` and `\\` put
/// back as they were.
fn named(line: &str, name: &str) -> Option<String> {
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        let (key, after) = rest.split_once('=')?;
        if key.contains([' ', '"']) {
            // Not a name: pass over the word and go on.
            rest = rest.split_once(' ')?.1;
            continue;
        }
        let (value, left) = match after.strip_prefix('"') {
            Some(quoted) => {
                let mut value = String::new();
                let mut letters = quoted.char_indices();
                let mut end = quoted.len();
                while let Some((at, letter)) = letters.next() {
                    match letter {
                        '\\' => match letters.next() {
                            Some((_, 'n')) => value.push('\n'),
                            Some((_, 't')) => value.push('\t'),
                            Some((_, other)) => value.push(other),
                            None => {}
                        },
                        '"' => {
                            end = at + 1;
                            break;
                        }
                        other => value.push(other),
                    }
                }
                (value, &quoted[end.min(quoted.len())..])
            }
            None => {
                let end = after.find(' ').unwrap_or(after.len());
                (after[..end].to_string(), &after[end..])
            }
        };
        if key == name {
            return Some(value);
        }
        rest = left;
    }
}

pub struct OllamaLogs;

impl Parser for OllamaLogs {
    fn artifact_id(&self) -> &'static str {
        "ollama_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &LOG_FIELDS_WITH_ERROR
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
        let mut count = 0u64;
        for source in sources {
            let log = file_name(&source.original_path);
            let text = match crate::lnk::bytes_of(source) {
                Ok(bytes) => log_text(&bytes),
                Err(e) => {
                    let mut entry = blank(source, &LOG_FIELDS_WITH_ERROR);
                    put(&mut entry, "log", json!(log));
                    put(&mut entry, "error", json!(e.to_string()));
                    count += 1;
                    sink(Value::Object(entry))?;
                    continue;
                }
            };
            for (index, line) in text.split('\n').enumerate() {
                let line = line.trim_end_matches('\r');
                if line.trim().is_empty() {
                    continue;
                }
                let mut entry = blank(source, &LOG_FIELDS_WITH_ERROR);
                put(&mut entry, "log", json!(log));
                put(&mut entry, "line", json!(index + 1));
                if let Some(request) = line.strip_prefix("[GIN] ") {
                    // `2024/03/01 - 10:20:30 | 200 | 1.5s | 127.0.0.1 | POST "/api/chat"`
                    let parts: Vec<&str> = request.split('|').map(str::trim).collect();
                    if let [when, status, duration, client, asked] = parts.as_slice() {
                        put(&mut entry, "time_written", json!(when));
                        put(&mut entry, "http_status", json!(status.parse::<i64>().ok()));
                        put(&mut entry, "duration", json!(duration));
                        put(&mut entry, "client", json!(client));
                        let (method, path) = asked.split_once(' ').unwrap_or((asked, ""));
                        put(&mut entry, "http_method", json!(method));
                        let path = path.trim().trim_matches('"');
                        if !path.is_empty() {
                            put(&mut entry, "http_path", json!(path));
                        }
                    }
                } else if line.starts_with("time=") {
                    let when = named(line, "time");
                    put(
                        &mut entry,
                        "timestamp",
                        json!(when.as_deref().and_then(written_time)),
                    );
                    put(&mut entry, "level", json!(named(line, "level")));
                    put(&mut entry, "origin", json!(named(line, "source")));
                    put(&mut entry, "message", json!(named(line, "msg")));
                }
                put(&mut entry, "text", json!(line));
                count += 1;
                sink(Value::Object(entry))?;
            }
        }
        Ok(json!({ "entries": count }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn app() -> Vec<u8> {
        database(&[
            (
                "chats",
                "CREATE TABLE chats(id TEXT PRIMARY KEY, title TEXT, created_at TIMESTAMP, browser_state TEXT)",
                vec![
                    (1, vec![text("chat-1"), text("A page"), text("2024-03-01 05:20:30.25-05:00"), V::Null]),
                    (2, vec![text("chat-2"), text("Empty"), V::Null, V::Null]),
                ],
            ),
            (
                "messages",
                "CREATE TABLE messages(id INTEGER PRIMARY KEY, chat_id TEXT, role TEXT, content TEXT, thinking TEXT, \
                 stream BOOLEAN, model_name TEXT, model_cloud BOOLEAN, model_ollama_host BOOLEAN, created_at TIMESTAMP, \
                 updated_at TIMESTAMP, thinking_time_start TIMESTAMP, thinking_time_end TIMESTAMP, tool_result TEXT)",
                vec![
                    (
                        1,
                        vec![
                            V::Null,
                            text("chat-1"),
                            text("user"),
                            text("add a page"),
                            V::Null,
                            V::Integer(0),
                            text("made-up:1b"),
                            V::Integer(0),
                            V::Null,
                            text("2024-03-01 05:20:30.25-05:00"),
                            V::Integer(WHEN / 1000),
                            V::Null,
                            V::Null,
                            V::Null,
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Null,
                            text("chat-1"),
                            text("assistant"),
                            text("done"),
                            text("thought"),
                            V::Integer(1),
                            text("made-up:1b"),
                            V::Integer(1),
                            V::Null,
                            text("not a time"),
                            V::Null,
                            V::Null,
                            V::Null,
                            text("ok"),
                        ],
                    ),
                ],
            ),
            (
                "tool_calls",
                "CREATE TABLE tool_calls(id INTEGER PRIMARY KEY, message_id INTEGER, type TEXT, function_name TEXT, \
                 function_arguments TEXT, function_result TEXT)",
                vec![(1, vec![V::Null, V::Integer(2), text("function"), text("search"), text("{}"), text("none")])],
            ),
            (
                "attachments",
                "CREATE TABLE attachments(id INTEGER PRIMARY KEY, message_id INTEGER, filename TEXT, data BLOB)",
                vec![(1, vec![V::Null, V::Integer(1), text("notes.txt"), V::Blob(b"abc".to_vec())])],
            ),
            (
                "settings",
                "CREATE TABLE settings(id INTEGER PRIMARY KEY, device_id TEXT, expose BOOLEAN, selected_model TEXT, \
                 context_length INTEGER, window_width INTEGER)",
                vec![(1, vec![V::Null, text("device-1"), V::Integer(1), text("made-up:1b"), V::Integer(4096), V::Integer(800)])],
            ),
            (
                "users",
                "CREATE TABLE users(name TEXT, email TEXT, plan TEXT, cached_at TIMESTAMP)",
                vec![(1, vec![text("Ada"), text("ada@example.com"), text("free"), text("2024-03-01 05:20:30.25-05:00")])],
            ),
        ])
    }

    const DB: &str = "C:\\Users\\ada\\AppData\\Local\\Ollama\\db.sqlite";

    #[test]
    fn a_conversation_is_read_with_its_calls_and_what_was_sent() {
        let entries = OLLAMA_MESSAGES
            .parse(&[SourceFile::from_bytes(DB, app())])
            .unwrap();
        crate::assert_declared_fields("ollama_messages", OLLAMA_MESSAGES.fields, &entries);
        assert_eq!(entries.len(), 3);
        let asked = &entries[0];
        assert_eq!(asked["username"], "ada");
        assert_eq!(asked["chat_id"], "chat-1");
        assert_eq!(asked["chat_title"], "A page");
        assert_eq!(asked["chat_created_at"], WHEN);
        assert_eq!(asked["message_id"], 1);
        assert_eq!(asked["role"], "user");
        assert_eq!(asked["text"], "add a page");
        assert_eq!(asked["model"], "made-up:1b");
        assert_eq!(asked["model_cloud"], false);
        assert_eq!(asked["model_ollama_host"], Value::Null);
        assert_eq!(asked["created_at"], WHEN);
        assert_eq!(asked["created_at_written"], "2024-03-01 05:20:30.25-05:00");
        assert_eq!(asked["updated_at"], WHEN / 1000 * 1000);
        assert_eq!(
            asked["attachments"],
            json!([{"id": 1, "filename": "notes.txt", "size": 3,
                    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}])
        );
        assert_eq!(asked["tool_calls"], Value::Null);
        let answered = &entries[1];
        assert_eq!(answered["thinking"], "thought");
        assert_eq!(answered["stream"], true);
        assert_eq!(answered["model_cloud"], true);
        // A time that cannot be read is still given as stored.
        assert_eq!(answered["created_at"], Value::Null);
        assert_eq!(answered["created_at_written"], "not a time");
        assert_eq!(answered["tool_result"], "ok");
        assert_eq!(answered["tool_calls"][0]["function_name"], "search");
        // A conversation nothing has been said in.
        assert_eq!(entries[2]["chat_id"], "chat-2");
        assert_eq!(entries[2]["chat_title"], "Empty");
        assert_eq!(entries[2]["message_id"], Value::Null);
    }

    #[test]
    fn settings_are_read_with_the_account_and_the_rest_of_the_row() {
        let entries = OLLAMA_SETTINGS
            .parse(&[SourceFile::from_bytes(DB, app())])
            .unwrap();
        crate::assert_declared_fields("ollama_settings", OLLAMA_SETTINGS.fields, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["device_id"], "device-1");
        assert_eq!(entries[0]["expose"], true);
        assert_eq!(entries[0]["selected_model"], "made-up:1b");
        assert_eq!(entries[0]["context_length"], 4096);
        assert_eq!(entries[0]["browser"], Value::Null);
        assert_eq!(entries[0]["account_email"], "ada@example.com");
        assert_eq!(entries[0]["account_cached_at"], WHEN);
        assert_eq!(entries[0]["other"], json!({"id": 1, "window_width": 800}));
    }

    #[test]
    fn history_models_and_logs_are_read() {
        let typed = OllamaHistory
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.ollama\\history",
                b"first question\r\n\nsecond\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("ollama_history", &HISTORY_FIELDS, &typed);
        assert_eq!(typed.len(), 2);
        assert_eq!(typed[0]["text"], "first question");
        assert_eq!(typed[1]["line"], 3);

        let mut file = SourceFile::from_bytes(
            "C:\\Users\\ada\\.ollama\\models\\manifests\\registry.example.com\\library\\made-up\\1b",
            br#"{"schemaVersion":2,"mediaType":"m","config":{"digest":"sha256:c","size":10},
                "layers":[{"mediaType":"model","digest":"sha256:a","size":100},{"mediaType":"license","digest":"sha256:b","size":5}],
                "extra":true}"#
                .to_vec(),
        );
        file.created = Some(WHEN);
        let models = OllamaModels.parse(&[file]).unwrap();
        crate::assert_declared_fields("ollama_models", &MODEL_FIELDS, &models);
        assert_eq!(models[0]["store"], "manifests");
        assert_eq!(models[0]["registry"], "registry.example.com");
        assert_eq!(models[0]["namespace"], "library");
        assert_eq!(models[0]["model"], "made-up");
        assert_eq!(models[0]["tag"], "1b");
        assert_eq!(models[0]["schema_version"], 2);
        assert_eq!(models[0]["config_digest"], "sha256:c");
        assert_eq!(models[0]["layers"][1]["media_type"], "license");
        assert_eq!(models[0]["total_size"], 115);
        assert_eq!(models[0]["created"], WHEN);
        assert_eq!(models[0]["other"], json!({"extra": true}));

        let logs = OllamaLogs
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\AppData\\Local\\Ollama\\server.log",
                b"time=2024-03-01T05:20:30.250-05:00 level=INFO source=routes.go:12 msg=\"Listening on \\\"here\\\"\" extra=1\n[GIN] 2024/03/01 - 05:20:31 | 200 |      1.5s |       127.0.0.1 | POST     \"/api/chat\"\nsomething else\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("ollama_logs", &LOG_FIELDS_WITH_ERROR, &logs);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0]["timestamp"], WHEN);
        assert_eq!(logs[0]["level"], "INFO");
        assert_eq!(logs[0]["origin"], "routes.go:12");
        assert_eq!(logs[0]["message"], "Listening on \"here\"");
        assert_eq!(logs[1]["time_written"], "2024/03/01 - 05:20:31");
        assert_eq!(logs[1]["http_status"], 200);
        assert_eq!(logs[1]["duration"], "1.5s");
        assert_eq!(logs[1]["client"], "127.0.0.1");
        assert_eq!(logs[1]["http_method"], "POST");
        assert_eq!(logs[1]["http_path"], "/api/chat");
        assert_eq!(logs[2]["text"], "something else");
        assert_eq!(logs[2]["timestamp"], Value::Null);
        assert_eq!(
            named("a=1 b=\"two words\" c=3", "b").as_deref(),
            Some("two words")
        );
        assert_eq!(named("a=1 b=2", "c"), None);
    }
}
