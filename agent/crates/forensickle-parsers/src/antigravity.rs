//! Antigravity CLI, Google's coding agent for the terminal, which took
//! the place of Gemini CLI in 2026 and keeps what it does under Gemini
//! CLI's folder: `.gemini\antigravity-cli` in the user's profile.
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental. Every artifact's entries begin with `source`, `username`
//! and `user_sid` and end with `error`. Times are UTC epoch milliseconds
//! unless said otherwise.
//!
//! Each conversation is kept three ways: as a transcript in full, as the
//! same transcript with long fields cut short, and as a database of its
//! steps. `antigravity_steps` reads the transcript in full, and the cut
//! one only where there is no full one. The database holds each step in
//! a packed form that is not decoded here.
//!
//! `antigravity_steps`: each step of each conversation.
//!   conversation_id     the folder the transcript is under
//!   line, step_index
//!   type                USER_INPUT, PLANNER_RESPONSE, GENERIC,
//!                       ERROR_MESSAGE and so on, as written
//!   origin              the line's `source`: USER_EXPLICIT, MODEL or
//!                       SYSTEM, as written
//!   status, created_at, model
//!   text, thinking, step_error
//!   tool_calls          each call: its name and what it was given
//!   commands            the command lines among them
//!   file_paths          the paths among them
//!   input_tokens, output_tokens, cache_read_tokens
//!   cut_short           true if this is from the transcript whose long
//!                       fields are cut short
//!   truncated_fields    the fields cut short, where the line says
//!   raw                 a line that is not JSON, or has more than these,
//!                       as written
//!
//! `antigravity_conversations`: one entry for each conversation the
//! program knows of, from `conversation_summaries.db`.
//!   conversation_id, title, preview, step_count
//!   last_modified_time, last_user_input_time,
//!   last_user_input_step_index
//!   workspace_uris, status, conversation_source, project_id,
//!   agent_name, app_data_dir
//!   parent_conversation_id, nesting_depth
//!   battle_id, winning_conversation_id, not_fully_idle, killed
//!   other               the rest of the row that is not packed data
//!
//! `antigravity_history`: each line typed, from `history.jsonl`.
//!   line, timestamp, display, workspace, conversation_id, type
//!   raw                 a line that is not JSON, as written
//!
//! `antigravity_step_outputs`: what a step's tool gave back, kept whole.
//!   conversation_id, step_index
//!   size, created, modified, accessed, changed, sha256, is_text, text
//!
//! `antigravity_logs`: the program's logs, a line to an entry.
//!   log, line, text
//!   level               I, W, E or F, as written
//!   time_written        the month and day and the time the line begins
//!                       with, as written: `0301 10:20:30.250000`. The
//!                       log says neither the year nor the zone.
//!   thread, origin, message
//!
//! `antigravity_settings`: the small files that say whose account is in
//! use and which folders were trusted, each given whole.
//!   name                the file
//!   content             what it holds, as stored, of what such a file
//!                       has been seen to hold
//!   not_given           the names of anything else in it: a name not seen
//!                       before is named and its value left in the file
//!   file_created, file_modified

use std::collections::HashSet;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::ai_tool_stores::{file_name, log_text, plain, put_file, under};
use crate::ai_tools::{blank, each_line, put, time_of};
use crate::app_databases::{AppDatabase, Entry, Give};
use crate::ollama::{as_stored, flag, stored_time};
use crate::sqlite::{Database, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// The conversation a file under `brain` is of.
fn conversation_of(path: &str) -> Option<String> {
    let (_, parts) = under(path, "brain")?;
    parts.first().map(|part| part.to_string())
}

const STEP_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "conversation_id",
    "line",
    "step_index",
    "type",
    "origin",
    "status",
    "created_at",
    "model",
    "text",
    "thinking",
    "step_error",
    "tool_calls",
    "commands",
    "file_paths",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cut_short",
    "truncated_fields",
    "raw",
    "error",
];

/// A step's fields that have a name here.
const STEP_NAMED: [&str; 14] = [
    "step_index",
    "type",
    "source",
    "status",
    "created_at",
    "model",
    "content",
    "thinking",
    "error",
    "tool_calls",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "truncated_fields",
];

pub struct AntigravitySteps;

impl Parser for AntigravitySteps {
    fn artifact_id(&self) -> &'static str {
        "antigravity_steps"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &STEP_FIELDS
    }

    // Not streamed: which transcript of a conversation is read depends on
    // whether the other is there.
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let full_name = "transcript_full.jsonl";
        let folder_of = |path: &str| {
            let cut = path.rfind(['\\', '/']).unwrap_or(0);
            plain(&path[..cut])
        };
        let have_full: HashSet<String> = sources
            .iter()
            .filter(|s| file_name(&s.original_path).eq_ignore_ascii_case(full_name))
            .map(|s| folder_of(&s.original_path))
            .collect();
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            let full = name.eq_ignore_ascii_case(full_name);
            let cut = name.eq_ignore_ascii_case("transcript.jsonl");
            // The cut transcript is passed over where the full one is
            // there, and so is anything that is neither.
            if !(full || cut && !have_full.contains(&folder_of(&source.original_path))) {
                continue;
            }
            let conversation = conversation_of(&source.original_path);
            each_line(source, &mut |number, read, written| {
                let mut entry = blank(source, &STEP_FIELDS);
                put(&mut entry, "conversation_id", json!(conversation));
                put(&mut entry, "line", json!(number));
                put(&mut entry, "cut_short", json!(cut));
                match read {
                    Ok(Value::Object(step)) => {
                        for (stored, field) in [
                            ("step_index", "step_index"),
                            ("type", "type"),
                            ("source", "origin"),
                            ("status", "status"),
                            ("model", "model"),
                            ("content", "text"),
                            ("thinking", "thinking"),
                            ("error", "step_error"),
                            ("input_tokens", "input_tokens"),
                            ("output_tokens", "output_tokens"),
                            ("cache_read_tokens", "cache_read_tokens"),
                            ("truncated_fields", "truncated_fields"),
                        ] {
                            if let Some(value) = step.get(stored) {
                                put(&mut entry, field, value.clone());
                            }
                        }
                        put(
                            &mut entry,
                            "created_at",
                            json!(step.get("created_at").and_then(time_of)),
                        );
                        if let Some(calls) = step.get("tool_calls").and_then(Value::as_array) {
                            let of = |name: &str| -> Vec<&str> {
                                calls
                                    .iter()
                                    .filter_map(|call| call.get("args")?.get(name)?.as_str())
                                    .collect()
                            };
                            put(&mut entry, "commands", json!(of("CommandLine")));
                            put(&mut entry, "file_paths", json!(of("Path")));
                            put(&mut entry, "tool_calls", json!(calls));
                        }
                        if step.keys().any(|key| !STEP_NAMED.contains(&key.as_str())) {
                            put(&mut entry, "raw", json!(written));
                        }
                    }
                    Ok(_) => put(&mut entry, "raw", json!(written)),
                    Err(reason) => {
                        put(&mut entry, "raw", json!(written));
                        put(&mut entry, "error", json!(reason));
                    }
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

const CONVERSATION_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "conversation_id",
    "title",
    "preview",
    "step_count",
    "last_modified_time",
    "last_user_input_time",
    "last_user_input_step_index",
    "workspace_uris",
    "status",
    "conversation_source",
    "project_id",
    "agent_name",
    "app_data_dir",
    "parent_conversation_id",
    "nesting_depth",
    "battle_id",
    "winning_conversation_id",
    "not_fully_idle",
    "killed",
    "other",
    "error",
];

const CONVERSATION_TEXT: [&str; 10] = [
    "conversation_id",
    "title",
    "preview",
    "workspace_uris",
    "status",
    "project_id",
    "agent_name",
    "app_data_dir",
    "battle_id",
    "winning_conversation_id",
];
const CONVERSATION_OTHER_NAMED: [&str; 9] = [
    "source",
    "parent_conversation_id",
    "step_count",
    "nesting_depth",
    "last_user_input_step_index",
    "last_modified_time",
    "last_user_input_time",
    "not_fully_idle",
    "killed",
];

fn conversations(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("conversation_summaries", &mut |_, row| {
        let mut entry = blank();
        for column in CONVERSATION_TEXT {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(
            &mut entry,
            "conversation_source",
            json!(row.string("source")),
        );
        put(
            &mut entry,
            "parent_conversation_id",
            json!(row.string("parent_conversation_id")),
        );
        for column in ["step_count", "nesting_depth", "last_user_input_step_index"] {
            put(&mut entry, column, as_stored(row, column));
        }
        for column in ["last_modified_time", "last_user_input_time"] {
            put(&mut entry, column, json!(stored_time(row, column)));
        }
        for column in ["not_fully_idle", "killed"] {
            put(&mut entry, column, json!(flag(row, column)));
        }
        let mut rest = serde_json::Map::new();
        for column in row.columns() {
            let named = CONVERSATION_TEXT
                .iter()
                .chain(&CONVERSATION_OTHER_NAMED)
                .any(|name| name.eq_ignore_ascii_case(column));
            // Packed data is left in the database.
            if !named && !matches!(row.cell(column), Some(Cell::Blob(_))) {
                rest.insert(column.to_string(), as_stored(row, column));
            }
        }
        if !rest.is_empty() {
            put(&mut entry, "other", Value::Object(rest));
        }
        give(entry)
    })
}

pub static ANTIGRAVITY_CONVERSATIONS: AppDatabase = AppDatabase {
    id: "antigravity_conversations",
    fields: &CONVERSATION_FIELDS,
    read: conversations,
    streamed: false,
};

const HISTORY_FIELDS: [&str; 11] = [
    "source",
    "username",
    "user_sid",
    "line",
    "timestamp",
    "display",
    "workspace",
    "conversation_id",
    "type",
    "raw",
    "error",
];

pub struct AntigravityHistory;

impl Parser for AntigravityHistory {
    fn artifact_id(&self) -> &'static str {
        "antigravity_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &HISTORY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            each_line(source, &mut |number, read, written| {
                let mut entry = blank(source, &HISTORY_FIELDS);
                put(&mut entry, "line", json!(number));
                match read {
                    Ok(Value::Object(line)) => {
                        put(
                            &mut entry,
                            "timestamp",
                            json!(line.get("timestamp").and_then(time_of)),
                        );
                        for (stored, field) in [
                            ("display", "display"),
                            ("workspace", "workspace"),
                            ("conversationId", "conversation_id"),
                            ("type", "type"),
                        ] {
                            if let Some(value) = line.get(stored) {
                                put(&mut entry, field, value.clone());
                            }
                        }
                        let named = [
                            "timestamp",
                            "display",
                            "workspace",
                            "conversationId",
                            "type",
                        ];
                        if line.keys().any(|key| !named.contains(&key.as_str())) {
                            put(&mut entry, "raw", json!(written));
                        }
                    }
                    Ok(_) => put(&mut entry, "raw", json!(written)),
                    Err(reason) => {
                        put(&mut entry, "raw", json!(written));
                        put(&mut entry, "error", json!(reason));
                    }
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

const OUTPUT_FIELDS: [&str; 14] = [
    "source",
    "username",
    "user_sid",
    "conversation_id",
    "step_index",
    "size",
    "created",
    "modified",
    "accessed",
    "changed",
    "sha256",
    "is_text",
    "text",
    "error",
];

pub struct AntigravityStepOutputs;

impl Parser for AntigravityStepOutputs {
    fn artifact_id(&self) -> &'static str {
        "antigravity_step_outputs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &OUTPUT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &OUTPUT_FIELDS);
            put(
                &mut entry,
                "conversation_id",
                json!(conversation_of(&source.original_path)),
            );
            // `...\steps\<step>\output.txt`.
            let step = source
                .original_path
                .rsplit(['\\', '/'])
                .nth(1)
                .and_then(|folder| folder.parse::<i64>().ok());
            put(&mut entry, "step_index", json!(step));
            if let Some(bytes) = put_file(&mut entry, source, true) {
                match String::from_utf8(bytes) {
                    Ok(text) => {
                        put(&mut entry, "is_text", json!(true));
                        put(&mut entry, "text", json!(text));
                    }
                    Err(_) => put(&mut entry, "is_text", json!(false)),
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const LOG_FIELDS: [&str; 11] = [
    "source",
    "username",
    "user_sid",
    "log",
    "line",
    "level",
    "time_written",
    "thread",
    "origin",
    "message",
    "text",
];

const LOG_FIELDS_WITH_ERROR: [&str; 12] = {
    let mut all = [""; 12];
    let mut at = 0;
    while at < 11 {
        all[at] = LOG_FIELDS[at];
        at += 1;
    }
    all[11] = "error";
    all
};

/// A log line's parts: `I0301 10:20:30.250000   1234 file.go:12] words`
/// gives the level, the month, day and time as written, the thread, the
/// place in the program and the words.
fn log_parts(line: &str) -> Option<(&str, &str, &str, &str, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < 21 || !matches!(bytes[0], b'I' | b'W' | b'E' | b'F') {
        return None;
    }
    let shaped = bytes[1..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b' '
        && bytes[6..14].iter().enumerate().all(|(at, byte)| match at {
            2 | 5 => *byte == b':',
            _ => byte.is_ascii_digit(),
        })
        && bytes[14] == b'.';
    if !shaped {
        return None;
    }
    let fraction = bytes[15..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let end = 15 + fraction;
    let rest = line[end..].trim_start();
    let (thread, rest) = rest.split_once(' ')?;
    if thread.is_empty() || !thread.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (origin, words) = rest
        .split_once("] ")
        .or_else(|| rest.strip_suffix(']').map(|origin| (origin, "")))?;
    Some((&line[..1], &line[1..end], thread, origin, words))
}

pub struct AntigravityLogs;

impl Parser for AntigravityLogs {
    fn artifact_id(&self) -> &'static str {
        "antigravity_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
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
                if let Some((level, written, thread, origin, words)) = log_parts(line) {
                    put(&mut entry, "level", json!(level));
                    put(&mut entry, "time_written", json!(written));
                    put(&mut entry, "thread", json!(thread.parse::<i64>().ok()));
                    put(&mut entry, "origin", json!(origin));
                    put(&mut entry, "message", json!(words));
                }
                put(&mut entry, "text", json!(line));
                count += 1;
                sink(Value::Object(entry))?;
            }
        }
        Ok(json!({ "entries": count }))
    }
}

/// What each of these files has been seen to hold, by its name under
/// `.gemini`: the names at its top, or `None` where the names are folders
/// and each says in a word how far it is trusted.
const SETTINGS_SEEN: [(&str, Option<&[&str]>); 4] = [
    ("google_accounts.json", Some(&["active", "old"])),
    ("projects.json", Some(&["projects"])),
    (
        "antigravity-cli\\settings.json",
        Some(&["trustedWorkspaces"]),
    ),
    ("trustedFolders.json", None),
];

/// A settings file's content with only what such a file has been seen to
/// hold, and the names of whatever else was in it. A program's settings
/// can come to hold keys (a server to connect to, with its token), and a
/// name not seen before is not assumed to be harmless: it is named, and
/// its value is left in the file.
fn seen_only(name: &str, content: Value) -> (Value, Vec<String>) {
    let Value::Object(held) = content else {
        return (content, Vec::new());
    };
    let seen = SETTINGS_SEEN
        .iter()
        .find(|(file, _)| file.eq_ignore_ascii_case(name))
        .map(|(_, names)| *names);
    let mut given = serde_json::Map::new();
    let mut not_given = Vec::new();
    for (key, value) in held {
        let known = match seen {
            // A file not seen before: nothing in it is known.
            None => false,
            Some(Some(names)) => names.contains(&key.as_str()),
            // Folders, each with a word.
            Some(None) => value.is_string(),
        };
        if known {
            given.insert(key, value);
        } else {
            not_given.push(key);
        }
    }
    (Value::Object(given), not_given)
}

const SETTING_FIELDS: [&str; 9] = [
    "source",
    "username",
    "user_sid",
    "name",
    "content",
    "not_given",
    "file_created",
    "file_modified",
    "error",
];

pub struct AntigravitySettings;

impl Parser for AntigravitySettings {
    fn artifact_id(&self) -> &'static str {
        "antigravity_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &SETTING_FIELDS);
            // The program has two files named `settings.json`, so the
            // folder is given with the name where it is the program's own.
            let (_, parts) = under(&source.original_path, ".gemini").unwrap_or_default();
            let name = if parts.is_empty() {
                file_name(&source.original_path).to_string()
            } else {
                parts.join("\\")
            };
            put(&mut entry, "name", json!(&name));
            put(&mut entry, "file_created", json!(source.created));
            put(&mut entry, "file_modified", json!(source.modified));
            let read = crate::lnk::bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("not JSON: {e}"))
                });
            match read {
                Ok(content) => {
                    let (content, not_given) = seen_only(&name, content);
                    put(&mut entry, "content", content);
                    if !not_given.is_empty() {
                        put(&mut entry, "not_given", json!(not_given));
                    }
                }
                Err(reason) => put(&mut entry, "error", json!(reason)),
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const AT: &str = "2024-03-01T10:20:30.250Z";
    const CLI: &str = "C:\\Users\\ada\\.gemini\\antigravity-cli";

    fn lines(all: &[Value]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in all {
            out.extend_from_slice(line.to_string().as_bytes());
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn the_full_transcript_is_read_and_the_cut_one_only_without_it() {
        let logs = |conversation: &str, name: &str| {
            format!("{CLI}\\brain\\{conversation}\\.system_generated\\logs\\{name}")
        };
        let steps = lines(&[
            json!({"step_index": 0, "type": "USER_INPUT", "source": "USER_EXPLICIT", "status": "DONE",
                   "created_at": AT, "content": "add a page"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "source": "MODEL", "status": "DONE",
                   "created_at": AT, "model": "made-up", "thinking": "hm", "input_tokens": 10, "output_tokens": 4,
                   "tool_calls": [{"name": "run_command", "args": {"CommandLine": "dir", "toolSummary": "list"}},
                                  {"name": "write_file", "args": {"Path": "D:\\work\\page.html", "Content": "x"}}]}),
            json!({"step_index": 2, "type": "ERROR_MESSAGE", "source": "SYSTEM", "status": "DONE",
                   "created_at": AT, "error": "refused", "something_new": 1}),
        ]);
        let entries = AntigravitySteps
            .parse(&[
                SourceFile::from_bytes(logs("conv-1", "transcript.jsonl"), b"{\"step_index\":0}\n".to_vec()),
                SourceFile::from_bytes(logs("conv-1", "transcript_full.jsonl"), steps),
                SourceFile::from_bytes(
                    logs("conv-2", "transcript.jsonl"),
                    b"{\"step_index\":0,\"type\":\"USER_INPUT\",\"truncated_fields\":[\"content\"]}\nnot json\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{CLI}\\brain\\conv-1\\.system_generated\\logs\\chunks\\transcript\\00000000.jsonl"),
                    b"{\"step_index\":0}\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("antigravity_steps", &STEP_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let asked = &entries[0];
        assert_eq!(asked["username"], "ada");
        assert_eq!(asked["conversation_id"], "conv-1");
        assert_eq!(asked["type"], "USER_INPUT");
        assert_eq!(asked["origin"], "USER_EXPLICIT");
        assert_eq!(asked["created_at"], WHEN);
        assert_eq!(asked["text"], "add a page");
        assert_eq!(asked["cut_short"], false);
        assert_eq!(asked["raw"], Value::Null);
        let planned = &entries[1];
        assert_eq!(planned["model"], "made-up");
        assert_eq!(planned["commands"], json!(["dir"]));
        assert_eq!(planned["file_paths"], json!(["D:\\work\\page.html"]));
        assert_eq!(planned["tool_calls"][1]["name"], "write_file");
        assert_eq!(planned["input_tokens"], 10);
        assert_eq!(entries[2]["step_error"], "refused");
        assert!(entries[2]["raw"]
            .as_str()
            .unwrap()
            .contains("something_new"));
        assert_eq!(entries[3]["conversation_id"], "conv-2");
        assert_eq!(entries[3]["cut_short"], true);
        assert_eq!(entries[3]["truncated_fields"], json!(["content"]));
        assert_eq!(entries[4]["raw"], "not json");
    }

    #[test]
    fn a_conversation_is_read_from_the_summaries() {
        let text = |value: &str| V::Text(value.to_string());
        let raw = database(&[(
            "conversation_summaries",
            "CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY, title TEXT, step_count INTEGER, \
             last_modified_time datetime, source TEXT, killed numeric, raw_summary BLOB, extra TEXT)",
            vec![(
                1,
                vec![
                    text("conv-1"),
                    text("A page"),
                    V::Integer(27),
                    text("2024-03-01 05:20:30.25-05:00"),
                    text(""),
                    V::Integer(0),
                    V::Blob(vec![1, 2, 3]),
                    text("more"),
                ],
            )],
        )]);
        let entries = ANTIGRAVITY_CONVERSATIONS
            .parse(&[SourceFile::from_bytes(
                format!("{CLI}\\conversation_summaries.db"),
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields(
            "antigravity_conversations",
            ANTIGRAVITY_CONVERSATIONS.fields,
            &entries,
        );
        assert_eq!(entries[0]["conversation_id"], "conv-1");
        assert_eq!(entries[0]["title"], "A page");
        assert_eq!(entries[0]["step_count"], 27);
        assert_eq!(entries[0]["last_modified_time"], WHEN);
        assert_eq!(entries[0]["conversation_source"], "");
        assert_eq!(entries[0]["killed"], false);
        assert_eq!(entries[0]["preview"], Value::Null);
        assert_eq!(entries[0]["other"], json!({"extra": "more"}));
    }

    #[test]
    fn history_outputs_logs_and_settings_are_read() {
        let typed = AntigravityHistory
            .parse(&[SourceFile::from_bytes(
                format!("{CLI}\\history.jsonl"),
                lines(&[
                    json!({"display": "add a page", "timestamp": WHEN, "workspace": "D:\\work", "conversationId": "conv-1"}),
                    json!({"display": "/quit", "timestamp": WHEN, "workspace": "D:\\work", "type": "slash_command", "new": 1}),
                ]),
            )])
            .unwrap();
        crate::assert_declared_fields("antigravity_history", &HISTORY_FIELDS, &typed);
        assert_eq!(typed[0]["display"], "add a page");
        assert_eq!(typed[0]["timestamp"], WHEN);
        assert_eq!(typed[0]["conversation_id"], "conv-1");
        assert_eq!(typed[0]["raw"], Value::Null);
        assert_eq!(typed[1]["type"], "slash_command");
        assert!(typed[1]["raw"].as_str().unwrap().contains("new"));

        let outputs = AntigravityStepOutputs
            .parse(&[SourceFile::from_bytes(
                format!("{CLI}\\brain\\conv-1\\.system_generated\\steps\\12\\output.txt"),
                b"abc".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("antigravity_step_outputs", &OUTPUT_FIELDS, &outputs);
        assert_eq!(outputs[0]["conversation_id"], "conv-1");
        assert_eq!(outputs[0]["step_index"], 12);
        assert_eq!(outputs[0]["text"], "abc");
        assert_eq!(outputs[0]["size"], 3);

        let logs = AntigravityLogs
            .parse(&[SourceFile::from_bytes(
                format!("{CLI}\\log\\cli-20240301_102030.log"),
                b"I0301 10:20:30.250000    1234 server.go:12] started [here] now\r\nand more of it\nE0301 10:20:31.000001 7 a.go:3] failed\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("antigravity_logs", &LOG_FIELDS_WITH_ERROR, &logs);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0]["level"], "I");
        assert_eq!(logs[0]["time_written"], "0301 10:20:30.250000");
        assert_eq!(logs[0]["thread"], 1234);
        assert_eq!(logs[0]["origin"], "server.go:12");
        assert_eq!(logs[0]["message"], "started [here] now");
        assert_eq!(logs[1]["level"], Value::Null);
        assert_eq!(logs[1]["text"], "and more of it");
        assert_eq!(logs[2]["level"], "E");
        assert_eq!(logs[2]["thread"], 7);
        assert_eq!(log_parts("Information 10:20"), None);

        let settings = AntigravitySettings
            .parse(&[
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.gemini\\google_accounts.json",
                    br#"{"active":"ada@example.com","old":[]}"#.to_vec(),
                ),
                SourceFile::from_bytes(format!("{CLI}\\settings.json"), b"{".to_vec()),
                // Names not seen before, in a file that is known and in
                // one that is not, and a folder whose word is not a word.
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.gemini\\google_accounts.json",
                    br#"{"active":"ada@example.com","refreshToken":"made-up-token"}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.gemini\\settings.json",
                    br#"{"mcpServers":{"mail":{"env":{"KEY":"made-up-token"}}}}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.gemini\\trustedFolders.json",
                    br#"{"D:\\work":"TRUST_FOLDER","D:\\odd":{"key":"made-up-token"}}"#.to_vec(),
                ),
            ])
            .unwrap();
        assert_eq!(settings[0]["not_given"], Value::Null);
        assert_eq!(settings[2]["content"], json!({"active": "ada@example.com"}));
        assert_eq!(settings[2]["not_given"], json!(["refreshToken"]));
        assert_eq!(settings[3]["content"], json!({}));
        assert_eq!(settings[3]["not_given"], json!(["mcpServers"]));
        assert_eq!(settings[4]["content"], json!({"D:\\work": "TRUST_FOLDER"}));
        assert_eq!(settings[4]["not_given"], json!(["D:\\odd"]));
        assert!(!Value::Array(settings.clone())
            .to_string()
            .contains("made-up-token"));
        crate::assert_declared_fields("antigravity_settings", &SETTING_FIELDS, &settings);
        assert_eq!(settings[0]["name"], "google_accounts.json");
        assert_eq!(settings[0]["content"]["active"], "ada@example.com");
        assert_eq!(settings[1]["name"], "antigravity-cli\\settings.json");
        assert!(settings[1]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
    }
}
