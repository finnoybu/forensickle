//! Grok Build, the code editor that was Cursor until it was renamed at
//! the end of November 2026. Its folders still carry the old name:
//! `Cursor` under the roaming profile, `.cursor` in the user's profile.
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental. Every artifact's entries begin with `source`, `username`
//! and `user_sid` and end with `error`. Times are UTC epoch milliseconds.
//!
//! A conversation is kept in two places. The agent's transcript, a file
//! of JSON lines under `.cursor\projects`, has what was said and the
//! tools called, and no times. The editor's own database, `state.vscdb`,
//! has each message with its times, model and tokens, and each
//! conversation with what it changed. That database also holds keys the
//! editor uses to encrypt what it sends, and in older versions the
//! sign-in itself. A conversation is given whole, its keys with it; what
//! the database holds outside its conversations and messages is given by
//! `grok_build_state`, a key to an entry, as stored.
//!
//! `grok_build_transcripts`: each line of each agent transcript.
//!   project             the folder under `projects`, named for the
//!                       folder the editor had open
//!   conversation_id     the folder the transcript is in; none for a
//!                       transcript that is in no folder of its own
//!   line, role
//!   type, status        of a line that marks the end of a turn
//!   text                the words of the message's parts, one to a line
//!   tool_calls          each tool called: its name and what it was given
//!   commands            the command lines among them
//!   file_paths          the paths among them
//!   raw                 a line that is not JSON, as written
//!
//! `grok_build_tool_outputs`: what a tool gave back, kept whole beside
//! the transcripts.
//!   project, name, size, created, modified, accessed, changed, sha256,
//!   is_text, text
//!
//! `grok_build_conversations`: one entry for each conversation the
//! editor's database holds (`composerData:<id>`).
//!   composer_id, name, subtitle, created_at, last_updated_at
//!   status, unified_mode, force_mode, is_agentic, is_draft
//!   model, context_tokens_used, context_token_limit
//!   total_lines_added, total_lines_removed, files_changed_count,
//!   added_files, removed_files
//!   newly_created_files as stored
//!   workspace_id, workspace_uri
//!   draft_text          what was typed and not yet sent
//!   bubbles             how many messages the conversation lists
//!   sub_composer_ids, subagent_composer_ids, todos
//!   other               whatever else the conversation holds, as stored
//!
//! `grok_build_messages`: each message, and each part of one, that the
//! database holds (`bubbleId:<conversation>:<message>`).
//!   composer_id, bubble_id
//!   part                what follows the message's id in the key, for a
//!                       step or a tool call within it
//!   type                as the editor numbers it
//!   role                user for 1 and assistant for 2
//!   created_at, started_at, completed_at
//!   text, thinking, thinking_duration_ms
//!   model, request_id, checkpoint_id, is_agentic, unified_mode
//!   input_tokens, output_tokens
//!   tool_name, tool_call_id, tool_index, tool_status, tool_params,
//!   tool_raw_args, tool_result, tool_error
//!                       of a tool call
//!   other               whatever else the message holds, as stored. A
//!                       field named above is not given again, and of
//!                       an object one of them was taken from (the
//!                       thinking, the model, the token counts, the tool
//!                       call) what is left of it is given. There are
//!                       many messages and most of what else they hold
//!                       is empty, so a field that holds nothing (no
//!                       value, an empty text, an empty list, an empty
//!                       object) is left out: absent here means absent
//!                       or empty in the database. A false or a zero is
//!                       a value and is given.
//!
//! `grok_build_ai_code`: what the editor notes of code its AI wrote,
//! from `ai-tracking`.
//!   record              `code_hash`: a piece of code written by the AI.
//!                       `deleted_file`: a file it deleted.
//!   hash, origin, file_name, file_extension, request_id,
//!   conversation_id, model, timestamp, created_at
//!   git_path, composer_id, deleted_at
//!
//! `grok_build_state`: every other key of the editor's databases, the
//! one for all its windows and the one of each workspace. They are the
//! editor's settings and what it remembers between runs: what was open,
//! what was last used, what each extension stored, and among them keys
//! and sign-ins.
//!   workspace_id        the folder a workspace's database is in; none
//!                       for the database of all windows
//!   table               `ItemTable` or `cursorDiskKV`
//!   key
//!   size, sha256        of the value as stored
//!   is_text, value      whether the value is text, and the value where
//!                       it is; one that is not is in the database, which
//!                       is kept as a source
//!
//! `grok_build_workspaces`: which folder each of the editor's workspace
//! stores is of, from `workspace.json`.
//!   workspace_id        the folder the file is in
//!   folder              the folder opened, as the editor writes it
//!   content             the file whole, where it has more than that
//!   file_created, file_modified

use forensickle_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ai_tool_stores::{file_name, put_file, under};
use crate::ai_tools::{blank, each_line, put, time_of};
use crate::app_databases::{AppDatabase, Entry, Give};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// A value of the editor's key-and-value tables, read as JSON. It is
/// stored as text or as the same text in bytes.
fn held(row: &Row<'_>) -> Option<Value> {
    match row.cell("value")? {
        Cell::Text(text) => serde_json::from_str(text).ok(),
        Cell::Blob(bytes) => serde_json::from_slice(bytes).ok(),
        _ => None,
    }
}

/// A time the editor wrote as a count or as text.
fn when(value: Option<&Value>) -> Option<i64> {
    value.and_then(time_of)
}

fn at<'v>(value: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(value, |inner, name| inner.get(name))
}

const CONVERSATION_FIELDS: [&str; 31] = [
    "source",
    "username",
    "user_sid",
    "composer_id",
    "name",
    "subtitle",
    "created_at",
    "last_updated_at",
    "status",
    "unified_mode",
    "force_mode",
    "is_agentic",
    "is_draft",
    "model",
    "context_tokens_used",
    "context_token_limit",
    "total_lines_added",
    "total_lines_removed",
    "files_changed_count",
    "added_files",
    "removed_files",
    "newly_created_files",
    "workspace_id",
    "workspace_uri",
    "draft_text",
    "bubbles",
    "sub_composer_ids",
    "subagent_composer_ids",
    "todos",
    "other",
    "error",
];

/// A conversation's fields that are given as stored, and under what
/// name. Whatever else it holds is given in `other`.
const CONVERSATION_AS_STORED: [(&str, &str); 18] = [
    ("name", "name"),
    ("subtitle", "subtitle"),
    ("status", "status"),
    ("unifiedMode", "unified_mode"),
    ("forceMode", "force_mode"),
    ("isAgentic", "is_agentic"),
    ("isDraft", "is_draft"),
    ("contextTokensUsed", "context_tokens_used"),
    ("contextTokenLimit", "context_token_limit"),
    ("totalLinesAdded", "total_lines_added"),
    ("totalLinesRemoved", "total_lines_removed"),
    ("filesChangedCount", "files_changed_count"),
    ("addedFiles", "added_files"),
    ("removedFiles", "removed_files"),
    ("newlyCreatedFiles", "newly_created_files"),
    ("subComposerIds", "sub_composer_ids"),
    ("subagentComposerIds", "subagent_composer_ids"),
    ("todos", "todos"),
];

fn conversations(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("cursorDiskKV", &mut |_, row| {
        let Some(key) = row.string("key") else {
            return Ok(());
        };
        let Some(id) = key.strip_prefix("composerData:") else {
            return Ok(());
        };
        let mut entry = blank();
        put(&mut entry, "composer_id", json!(id));
        let Some(said) = held(row) else {
            put(&mut entry, "error", json!("the value is not JSON"));
            return give(entry);
        };
        for (stored, field) in CONVERSATION_AS_STORED {
            if let Some(value) = said.get(stored) {
                put(&mut entry, field, value.clone());
            }
        }
        put(&mut entry, "created_at", json!(when(said.get("createdAt"))));
        put(
            &mut entry,
            "last_updated_at",
            json!(when(said.get("lastUpdatedAt"))),
        );
        put(
            &mut entry,
            "model",
            json!(at(&said, &["modelConfig", "modelName"])),
        );
        put(
            &mut entry,
            "workspace_id",
            json!(at(&said, &["workspaceIdentifier", "id"])),
        );
        put(
            &mut entry,
            "workspace_uri",
            json!(at(&said, &["workspaceIdentifier", "uri"])),
        );
        put(&mut entry, "draft_text", json!(said.get("text")));
        put(
            &mut entry,
            "bubbles",
            json!(said
                .get("fullConversationHeadersOnly")
                .and_then(Value::as_array)
                .map(Vec::len)),
        );
        // The rest, as stored. What a field above is only a part or a
        // count of (the model's settings, the workspace, the list of
        // messages) is here whole.
        if let Value::Object(all) = &said {
            let rest: serde_json::Map<String, Value> = all
                .iter()
                .filter(|(name, _)| {
                    !CONVERSATION_AS_STORED
                        .iter()
                        .any(|(stored, _)| stored == name)
                        && !["createdAt", "lastUpdatedAt", "text"].contains(&name.as_str())
                })
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            if !rest.is_empty() {
                put(&mut entry, "other", Value::Object(rest));
            }
        }
        give(entry)
    })
}

pub static GROK_BUILD_CONVERSATIONS: AppDatabase = AppDatabase {
    id: "grok_build_conversations",
    fields: &CONVERSATION_FIELDS,
    read: conversations,
    streamed: false,
};

const MESSAGE_FIELDS: [&str; 31] = [
    "source",
    "username",
    "user_sid",
    "composer_id",
    "bubble_id",
    "part",
    "type",
    "role",
    "created_at",
    "started_at",
    "completed_at",
    "text",
    "thinking",
    "thinking_duration_ms",
    "model",
    "request_id",
    "checkpoint_id",
    "is_agentic",
    "unified_mode",
    "input_tokens",
    "output_tokens",
    "tool_name",
    "tool_call_id",
    "tool_index",
    "tool_status",
    "tool_params",
    "tool_raw_args",
    "tool_result",
    "tool_error",
    "other",
    "error",
];

/// Where each field of a message that is given as stored is in it.
const MESSAGE_AS_STORED: [(&str, &[&str]); 18] = [
    ("text", &["text"]),
    ("thinking", &["thinking", "text"]),
    ("thinking_duration_ms", &["thinkingDurationMs"]),
    ("model", &["modelInfo", "modelName"]),
    ("request_id", &["requestId"]),
    ("checkpoint_id", &["checkpointId"]),
    ("is_agentic", &["isAgentic"]),
    ("unified_mode", &["unifiedMode"]),
    ("input_tokens", &["tokenCount", "inputTokens"]),
    ("output_tokens", &["tokenCount", "outputTokens"]),
    ("tool_name", &["toolFormerData", "name"]),
    ("tool_call_id", &["toolFormerData", "toolCallId"]),
    ("tool_index", &["toolFormerData", "toolIndex"]),
    ("tool_status", &["toolFormerData", "status"]),
    ("tool_params", &["toolFormerData", "params"]),
    ("tool_raw_args", &["toolFormerData", "rawArgs"]),
    ("tool_result", &["toolFormerData", "result"]),
    ("tool_error", &["toolFormerData", "error"]),
];

/// The fields of a message that are read for a field of their own in
/// some other way than as stored.
const MESSAGE_READ: [&str; 4] = ["type", "createdAt", "startedAtMs", "completedAtMs"];

/// Whether a value holds nothing.
fn holds_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(list) => list.is_empty(),
        Value::Object(held) => held.is_empty(),
        _ => false,
    }
}

/// What a message holds beyond the fields it is given under: see the
/// note on `other` at the head of this file.
fn message_rest(said: &Value, bubble: &str) -> Option<Value> {
    let all = said.as_object()?;
    let mut rest = serde_json::Map::new();
    for (name, value) in all {
        if MESSAGE_READ.contains(&name.as_str()) {
            continue;
        }
        // The message's own id, where it is the one its key has.
        if name == "bubbleId" && value.as_str() == Some(bubble) {
            continue;
        }
        // The fields taken from it: the value itself, or parts of it.
        let taken: Vec<&str> = MESSAGE_AS_STORED
            .iter()
            .filter(|(_, path)| path[0] == name)
            .map(|(_, path)| path.get(1).copied().unwrap_or(""))
            .collect();
        let left = match value {
            _ if taken.contains(&"") => continue,
            Value::Object(inner) if !taken.is_empty() => Value::Object(
                inner
                    .iter()
                    .filter(|(part, _)| !taken.contains(&part.as_str()))
                    .map(|(part, value)| (part.clone(), value.clone()))
                    .collect(),
            ),
            other => other.clone(),
        };
        if !holds_nothing(&left) {
            rest.insert(name.clone(), left);
        }
    }
    (!rest.is_empty()).then_some(Value::Object(rest))
}

fn messages(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("cursorDiskKV", &mut |_, row| {
        let Some(key) = row.string("key") else {
            return Ok(());
        };
        let Some(rest) = key.strip_prefix("bubbleId:") else {
            return Ok(());
        };
        // `<conversation>:<message>`, and for a part of a message,
        // `/<part>` after it.
        let (ids, part) = match rest.split_once('/') {
            Some((ids, part)) => (ids, Some(part)),
            None => (rest, None),
        };
        let (composer, bubble) = ids.split_once(':').unwrap_or((ids, ""));
        let mut entry = blank();
        put(&mut entry, "composer_id", json!(composer));
        put(&mut entry, "bubble_id", json!(bubble));
        put(&mut entry, "part", json!(part));
        let Some(said) = held(row) else {
            put(&mut entry, "error", json!("the value is not JSON"));
            return give(entry);
        };
        let kind = said.get("type").and_then(Value::as_i64);
        put(&mut entry, "type", json!(said.get("type")));
        put(
            &mut entry,
            "role",
            json!(match kind {
                Some(1) => Some("user"),
                Some(2) => Some("assistant"),
                _ => None,
            }),
        );
        put(&mut entry, "created_at", json!(when(said.get("createdAt"))));
        put(
            &mut entry,
            "started_at",
            json!(when(said.get("startedAtMs"))),
        );
        put(
            &mut entry,
            "completed_at",
            json!(when(said.get("completedAtMs"))),
        );
        for (field, path) in MESSAGE_AS_STORED {
            if let Some(value) = at(&said, path) {
                put(&mut entry, field, value.clone());
            }
        }
        put(&mut entry, "other", json!(message_rest(&said, bubble)));
        give(entry)
    })
}

pub static GROK_BUILD_MESSAGES: AppDatabase = AppDatabase {
    id: "grok_build_messages",
    fields: &MESSAGE_FIELDS,
    read: messages,
    streamed: true,
};

const STATE_FIELDS: [&str; 11] = [
    "source",
    "username",
    "user_sid",
    "workspace_id",
    "table",
    "key",
    "size",
    "sha256",
    "is_text",
    "value",
    "error",
];

/// The two tables the editor keeps keys and values in.
const STATE_TABLES: [&str; 2] = ["ItemTable", "cursorDiskKV"];

/// Every key that is not a conversation or a message, with its value as
/// stored.
fn state(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    for table in STATE_TABLES {
        if !database.has_table(table) {
            continue;
        }
        database.rows(table, &mut |_, row| {
            let Some(key) = row.string("key") else {
                return Ok(());
            };
            if table == "cursorDiskKV"
                && (key.starts_with("composerData:") || key.starts_with("bubbleId:"))
            {
                return Ok(());
            }
            let mut entry = blank();
            let workspace = entry
                .get("source")
                .and_then(Value::as_str)
                .and_then(|path| under(path, "workspaceStorage"))
                .and_then(|(_, rest)| (rest.len() > 1).then(|| rest[0].to_string()));
            put(&mut entry, "workspace_id", json!(workspace));
            put(&mut entry, "table", json!(table));
            put(&mut entry, "key", json!(key));
            let (bytes, text): (&[u8], Option<&str>) = match row.cell("value") {
                Some(Cell::Text(text)) => (text.as_bytes(), Some(text.as_str())),
                Some(Cell::Blob(bytes)) => (bytes.as_slice(), std::str::from_utf8(bytes).ok()),
                Some(Cell::Null) | None => (&[], None),
                Some(_) => {
                    // A number, which the editor does not write here:
                    // given as its digits.
                    let digits = row.string("value").unwrap_or_default();
                    put(&mut entry, "size", json!(digits.len()));
                    put(&mut entry, "is_text", json!(true));
                    put(&mut entry, "value", json!(digits));
                    return give(entry);
                }
            };
            let digest: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            put(&mut entry, "size", json!(bytes.len()));
            put(&mut entry, "sha256", json!(digest));
            put(&mut entry, "is_text", json!(text.is_some()));
            put(&mut entry, "value", json!(text));
            give(entry)
        })?;
    }
    Ok(())
}

pub static GROK_BUILD_STATE: AppDatabase = AppDatabase {
    id: "grok_build_state",
    fields: &STATE_FIELDS,
    read: state,
    streamed: true,
};

const CODE_FIELDS: [&str; 17] = [
    "source",
    "username",
    "user_sid",
    "record",
    "hash",
    "origin",
    "file_name",
    "file_extension",
    "request_id",
    "conversation_id",
    "model",
    "timestamp",
    "created_at",
    "git_path",
    "composer_id",
    "deleted_at",
    "error",
];

fn ai_code(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let counted = |row: &Row<'_>, column: &str| -> Option<i64> {
        row.integer(column).and_then(crate::epoch::guessed)
    };
    database.rows("ai_code_hashes", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "record", json!("code_hash"));
        for (field, column) in [
            ("hash", "hash"),
            ("origin", "source"),
            ("file_name", "fileName"),
            ("file_extension", "fileExtension"),
            ("request_id", "requestId"),
            ("conversation_id", "conversationId"),
            ("model", "model"),
        ] {
            put(&mut entry, field, json!(row.string(column)));
        }
        put(&mut entry, "timestamp", json!(counted(row, "timestamp")));
        put(&mut entry, "created_at", json!(counted(row, "createdAt")));
        give(entry)
    })?;
    if database.has_table("ai_deleted_files") {
        database.rows("ai_deleted_files", &mut |_, row| {
            let mut entry = blank();
            put(&mut entry, "record", json!("deleted_file"));
            for (field, column) in [
                ("git_path", "gitPath"),
                ("composer_id", "composerId"),
                ("conversation_id", "conversationId"),
                ("model", "model"),
            ] {
                put(&mut entry, field, json!(row.string(column)));
            }
            put(&mut entry, "deleted_at", json!(counted(row, "deletedAt")));
            give(entry)
        })?;
    }
    Ok(())
}

pub static GROK_BUILD_AI_CODE: AppDatabase = AppDatabase {
    id: "grok_build_ai_code",
    fields: &CODE_FIELDS,
    read: ai_code,
    streamed: false,
};

const TRANSCRIPT_FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "project",
    "conversation_id",
    "line",
    "role",
    "type",
    "status",
    "text",
    "tool_calls",
    "commands",
    "file_paths",
    "raw",
    "error",
];

/// The folder under `projects` a file is in, and the parts after it.
fn project_of(path: &str) -> (Option<String>, Vec<&str>) {
    let (_, parts) = under(path, "projects").unwrap_or_default();
    (
        parts.first().map(|part| part.to_string()),
        parts.get(1..).map(<[&str]>::to_vec).unwrap_or_default(),
    )
}

pub struct GrokBuildTranscripts;

impl Parser for GrokBuildTranscripts {
    fn artifact_id(&self) -> &'static str {
        "grok_build_transcripts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TRANSCRIPT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let (project, rest) = project_of(&source.original_path);
            // `agent-transcripts\<conversation>\<file>`. A file directly
            // under `agent-transcripts` is in no conversation's folder,
            // and its own name is not a conversation.
            let conversation = match rest.as_slice() {
                [_, conversation, _file, ..] => Some(conversation.to_string()),
                _ => None,
            };
            each_line(source, &mut |number, read, written| {
                let mut entry = blank(source, &TRANSCRIPT_FIELDS);
                put(&mut entry, "project", json!(project));
                put(&mut entry, "conversation_id", json!(conversation));
                put(&mut entry, "line", json!(number));
                match read {
                    Ok(Value::Object(line)) => {
                        for name in ["role", "type", "status"] {
                            if let Some(value) = line.get(name) {
                                put(&mut entry, name, value.clone());
                            }
                        }
                        let parts = line
                            .get("message")
                            .and_then(|message| message.get("content"))
                            .and_then(Value::as_array);
                        if let Some(parts) = parts {
                            let words: Vec<&str> = parts
                                .iter()
                                .filter_map(|part| part.get("text").and_then(Value::as_str))
                                .collect();
                            if !words.is_empty() {
                                put(&mut entry, "text", json!(words.join("\n")));
                            }
                            let calls: Vec<Value> = parts
                                .iter()
                                .filter(|part| {
                                    part.get("type").and_then(Value::as_str) == Some("tool_use")
                                })
                                .map(|part| json!({"name": part.get("name"), "input": part.get("input")}))
                                .collect();
                            let of = |name: &str| -> Vec<&str> {
                                parts
                                    .iter()
                                    .filter_map(|part| part.get("input")?.get(name)?.as_str())
                                    .collect()
                            };
                            if !calls.is_empty() {
                                put(&mut entry, "commands", json!(of("command")));
                                put(&mut entry, "file_paths", json!(of("path")));
                                put(&mut entry, "tool_calls", json!(calls));
                            }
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
    "source", "username", "user_sid", "project", "name", "size", "created", "modified", "accessed",
    "changed", "sha256", "is_text", "text", "error",
];

pub struct GrokBuildToolOutputs;

impl Parser for GrokBuildToolOutputs {
    fn artifact_id(&self) -> &'static str {
        "grok_build_tool_outputs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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
                "project",
                json!(project_of(&source.original_path).0),
            );
            put(&mut entry, "name", json!(file_name(&source.original_path)));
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

const WORKSPACE_FIELDS: [&str; 9] = [
    "source",
    "username",
    "user_sid",
    "workspace_id",
    "folder",
    "content",
    "file_created",
    "file_modified",
    "error",
];

pub struct GrokBuildWorkspaces;

impl Parser for GrokBuildWorkspaces {
    fn artifact_id(&self) -> &'static str {
        "grok_build_workspaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &WORKSPACE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &WORKSPACE_FIELDS);
            let id = source.original_path.rsplit(['\\', '/']).nth(1);
            put(&mut entry, "workspace_id", json!(id));
            put(&mut entry, "file_created", json!(source.created));
            put(&mut entry, "file_modified", json!(source.modified));
            let read = crate::lnk::bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("not JSON: {e}"))
                });
            match read {
                Err(reason) => put(&mut entry, "error", json!(reason)),
                Ok(said) => {
                    put(&mut entry, "folder", json!(said.get("folder")));
                    let only_folder = said
                        .as_object()
                        .is_some_and(|held| held.keys().all(|key| key == "folder"));
                    if !only_folder {
                        put(&mut entry, "content", said);
                    }
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_a_message_holds_is_left_out_but_what_is_empty() {
        let message = json!({
            "type": 2, "bubbleId": "b9", "text": "done", "createdAt": AT,
            // Named fields' objects, with more in them than is named.
            "thinking": {"text": "hm", "signature": "made-up"},
            "modelInfo": {"modelName": "made-up"},
            "tokenCount": {"inputTokens": 10, "outputTokens": 4},
            "toolFormerData": {"name": "run_terminal", "status": "completed", "userDecision": "accepted"},
            // What has no field of its own.
            "codeBlocks": [{"uri": {"path": "/d:/work/page.html"}, "languageId": "html"}],
            "isThought": false, "attachedFoldersCount": 0, "capabilityType": 15,
            "context": {"selections": [], "notepads": []},
            // What holds nothing.
            "lints": [], "relevantFiles": [], "richText": "", "summary": null, "allThinkingBlocks": {}
        });
        let other_id = json!({"type": 1, "bubbleId": "not-the-keys", "text": "hello"});
        let raw = database(&[(
            "cursorDiskKV",
            "CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            vec![
                (
                    1,
                    vec![text("bubbleId:comp-1:b9"), text(&message.to_string())],
                ),
                (
                    2,
                    vec![text("bubbleId:comp-1:b10"), text(&other_id.to_string())],
                ),
                (
                    3,
                    vec![
                        text("bubbleId:comp-1:b11"),
                        text(r#"{"type": 1, "bubbleId": "b11", "text": "hi"}"#),
                    ],
                ),
            ],
        )]);
        let entries = GROK_BUILD_MESSAGES
            .parse(&[SourceFile::from_bytes(STATE, raw)])
            .unwrap();
        crate::assert_declared_fields("grok_build_messages", GROK_BUILD_MESSAGES.fields, &entries);
        assert_eq!(
            entries[0]["other"],
            json!({
                "thinking": {"signature": "made-up"},
                "toolFormerData": {"userDecision": "accepted"},
                "codeBlocks": [{"uri": {"path": "/d:/work/page.html"}, "languageId": "html"}],
                "isThought": false, "attachedFoldersCount": 0, "capabilityType": 15,
                "context": {"selections": [], "notepads": []}
            })
        );
        // Every field of the message is in a named field or in `other`,
        // or holds nothing.
        let given = entries[0]["other"].as_object().unwrap();
        for (name, value) in message.as_object().unwrap() {
            let named = [
                "type",
                "bubbleId",
                "text",
                "createdAt",
                "modelInfo",
                "tokenCount",
            ];
            assert!(
                named.contains(&name.as_str()) || given.contains_key(name) || holds_nothing(value),
                "{name} is in no field"
            );
        }
        assert_eq!(entries[0]["thinking"], "hm");
        assert_eq!(entries[0]["tool_name"], "run_terminal");
        // An id that is not the key's is kept; a message with nothing
        // else has no `other`.
        assert_eq!(entries[1]["other"], json!({"bubbleId": "not-the-keys"}));
        assert_eq!(entries[2]["other"], Value::Null);
    }

    #[test]
    fn a_transcript_in_no_folder_of_its_own_has_no_conversation() {
        let line =
            json!({"role": "user", "message": {"content": [{"type": "text", "text": "hello"}]}});
        let said = GrokBuildTranscripts
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.cursor\\projects\\d-work\\agent-transcripts\\loose.jsonl",
                (line.to_string() + "\n").into_bytes(),
            )])
            .unwrap();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0]["project"], "d-work");
        assert_eq!(said[0]["conversation_id"], Value::Null);
        assert_eq!(said[0]["text"], "hello");
    }
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const AT: &str = "2024-03-01T10:20:30.250Z";
    const STATE: &str =
        "C:\\Users\\ada\\AppData\\Roaming\\Cursor\\User\\globalStorage\\state.vscdb";

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn state() -> Vec<u8> {
        let conversation = json!({
            "composerId": "comp-1", "name": "A page", "createdAt": WHEN, "lastUpdatedAt": WHEN + 9,
            "status": "completed", "unifiedMode": "agent", "isAgentic": true, "isDraft": false,
            "modelConfig": {"modelName": "made-up"}, "totalLinesAdded": 3, "totalLinesRemoved": 1,
            "newlyCreatedFiles": [{"uri": {"path": "/d:/work/page.html"}}],
            "workspaceIdentifier": {"id": "ws-1", "uri": {"path": "/d:/work"}},
            "text": "not sent yet", "fullConversationHeadersOnly": [{"bubbleId": "b1"}, {"bubbleId": "b2"}],
            "blobEncryptionKey": "a made-up key", "somethingNew": "and this"
        });
        let asked = json!({"type": 1, "bubbleId": "b1", "text": "add a page", "createdAt": AT, "isAgentic": true,
                           "tokenCount": {"inputTokens": 0, "outputTokens": 0}});
        let answered = json!({"type": 2, "bubbleId": "b2", "text": "done", "createdAt": AT, "startedAtMs": WHEN,
                              "completedAtMs": WHEN + 5, "modelInfo": {"modelName": "made-up"}, "requestId": "r-1",
                              "thinking": {"text": "hm", "signature": "s"}, "thinkingDurationMs": 40,
                              "tokenCount": {"inputTokens": 10, "outputTokens": 4}});
        let called = json!({"type": 2, "bubbleId": "b2", "toolFormerData": {"name": "run_terminal", "toolCallId": "c-1",
                            "toolIndex": 0, "status": "error", "params": "{\"command\":\"dir\"}", "rawArgs": "{}",
                            "result": "", "error": "refused"}});
        database(&[(
            "cursorDiskKV",
            "CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            vec![
                (
                    1,
                    vec![
                        text("composerData:comp-1"),
                        V::Blob(conversation.to_string().into_bytes()),
                    ],
                ),
                (
                    2,
                    vec![text("bubbleId:comp-1:b1"), text(&asked.to_string())],
                ),
                (
                    3,
                    vec![
                        text("bubbleId:comp-1:b2"),
                        V::Blob(answered.to_string().into_bytes()),
                    ],
                ),
                (
                    4,
                    vec![
                        text("bubbleId:comp-1:b2/t:call-1-0"),
                        text(&called.to_string()),
                    ],
                ),
                (5, vec![text("agentKv:blob:00ff"), V::Blob(vec![1, 2, 3])]),
                (6, vec![text("bubbleId:comp-1:b3"), text("not json")]),
            ],
        )])
    }

    #[test]
    fn a_conversation_gives_its_named_fields_and_the_rest_as_stored() {
        let entries = GROK_BUILD_CONVERSATIONS
            .parse(&[SourceFile::from_bytes(STATE, state())])
            .unwrap();
        crate::assert_declared_fields(
            "grok_build_conversations",
            GROK_BUILD_CONVERSATIONS.fields,
            &entries,
        );
        assert_eq!(entries.len(), 1);
        let one = &entries[0];
        assert_eq!(one["username"], "ada");
        assert_eq!(one["composer_id"], "comp-1");
        assert_eq!(one["name"], "A page");
        assert_eq!(one["created_at"], WHEN);
        assert_eq!(one["last_updated_at"], WHEN + 9);
        assert_eq!(one["unified_mode"], "agent");
        assert_eq!(one["is_agentic"], true);
        assert_eq!(one["model"], "made-up");
        assert_eq!(one["total_lines_added"], 3);
        assert_eq!(
            one["newly_created_files"][0]["uri"]["path"],
            "/d:/work/page.html"
        );
        assert_eq!(one["workspace_id"], "ws-1");
        assert_eq!(one["draft_text"], "not sent yet");
        assert_eq!(one["bubbles"], 2);
        // Everything else it holds, its keys among it, and whole what a
        // field above is a part or a count of.
        assert_eq!(
            one["other"],
            json!({
                "composerId": "comp-1",
                "modelConfig": {"modelName": "made-up"},
                "workspaceIdentifier": {"id": "ws-1", "uri": {"path": "/d:/work"}},
                "fullConversationHeadersOnly": [{"bubbleId": "b1"}, {"bubbleId": "b2"}],
                "blobEncryptionKey": "a made-up key",
                "somethingNew": "and this"
            })
        );
    }

    #[test]
    fn every_other_key_is_given_with_its_value_as_stored() {
        let workspace =
            r"C:\Users\ada\AppData\Roaming\Cursor\User\workspaceStorage\ws-1\state.vscdb";
        let items = database(&[(
            "ItemTable",
            "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            vec![
                (1, vec![text("history.recent"), text("[\"one\"]")]),
                (2, vec![text("a.blob"), V::Blob(vec![0xff, 0x00])]),
            ],
        )]);
        let entries = GROK_BUILD_STATE
            .parse(&[
                SourceFile::from_bytes(STATE, state()),
                SourceFile::from_bytes(workspace, items),
            ])
            .unwrap();
        crate::assert_declared_fields("grok_build_state", GROK_BUILD_STATE.fields, &entries);
        // Of the six keys of the first database, the conversation and its
        // four messages are other artifacts'; the rest is here.
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["table"], "cursorDiskKV");
        assert_eq!(entries[0]["key"], "agentKv:blob:00ff");
        assert_eq!(entries[0]["workspace_id"], Value::Null);
        assert_eq!(entries[0]["size"], 3);
        assert_eq!(entries[0]["is_text"], true);
        assert_eq!(entries[0]["value"], "\u{1}\u{2}\u{3}");
        assert_eq!(entries[1]["table"], "ItemTable");
        assert_eq!(entries[1]["workspace_id"], "ws-1");
        assert_eq!(entries[1]["key"], "history.recent");
        assert_eq!(entries[1]["value"], "[\"one\"]");
        assert_eq!(
            entries[1]["sha256"],
            "79b2a602ceb42ef0c50814dc8e90274ab9c06e8fc8fab32355703f1dd6ccb452"
        );
        assert_eq!(entries[2]["key"], "a.blob");
        assert_eq!(entries[2]["is_text"], false);
        assert_eq!(entries[2]["value"], Value::Null);
        assert_eq!(entries[2]["size"], 2);
    }

    #[test]
    fn messages_and_their_parts_are_read_from_the_same_table() {
        let entries = GROK_BUILD_MESSAGES
            .parse(&[SourceFile::from_bytes(STATE, state())])
            .unwrap();
        crate::assert_declared_fields("grok_build_messages", GROK_BUILD_MESSAGES.fields, &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["composer_id"], "comp-1");
        assert_eq!(entries[0]["bubble_id"], "b1");
        assert_eq!(entries[0]["part"], Value::Null);
        assert_eq!(entries[0]["type"], 1);
        assert_eq!(entries[0]["role"], "user");
        assert_eq!(entries[0]["text"], "add a page");
        assert_eq!(entries[0]["created_at"], WHEN);
        assert_eq!(entries[1]["role"], "assistant");
        assert_eq!(entries[1]["started_at"], WHEN);
        assert_eq!(entries[1]["completed_at"], WHEN + 5);
        assert_eq!(entries[1]["model"], "made-up");
        assert_eq!(entries[1]["thinking"], "hm");
        assert_eq!(entries[1]["thinking_duration_ms"], 40);
        assert_eq!(entries[1]["input_tokens"], 10);
        assert_eq!(entries[2]["part"], "t:call-1-0");
        assert_eq!(entries[2]["tool_name"], "run_terminal");
        assert_eq!(entries[2]["tool_status"], "error");
        assert_eq!(entries[2]["tool_params"], "{\"command\":\"dir\"}");
        assert_eq!(entries[2]["tool_error"], "refused");
        assert_eq!(entries[3]["bubble_id"], "b3");
        assert_eq!(entries[3]["error"], "the value is not JSON");
    }

    #[test]
    fn code_the_ai_wrote_is_read_from_the_tracking_database() {
        let raw = database(&[
            (
                "ai_code_hashes",
                "CREATE TABLE ai_code_hashes (hash TEXT PRIMARY KEY, source TEXT NOT NULL, fileExtension TEXT, \
                 fileName TEXT, requestId TEXT, conversationId TEXT, timestamp INTEGER, model TEXT, createdAt INTEGER NOT NULL)",
                vec![(
                    1,
                    vec![
                        text("ab12cd34"),
                        text("composer"),
                        text("txt"),
                        text("D:\\work\\page.txt"),
                        text("r-1"),
                        text("comp-1"),
                        V::Integer(WHEN),
                        text("made-up"),
                        V::Integer(WHEN + 1),
                    ],
                )],
            ),
            (
                "ai_deleted_files",
                "CREATE TABLE ai_deleted_files (gitPath TEXT NOT NULL, composerId TEXT, conversationId TEXT, model TEXT, \
                 deletedAt INTEGER NOT NULL, PRIMARY KEY (gitPath, deletedAt))",
                vec![(1, vec![text("old.txt"), text("comp-1"), V::Null, V::Null, V::Integer(WHEN)])],
            ),
        ]);
        let entries = GROK_BUILD_AI_CODE
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.cursor\\ai-tracking\\ai-code-tracking.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("grok_build_ai_code", GROK_BUILD_AI_CODE.fields, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["record"], "code_hash");
        assert_eq!(entries[0]["hash"], "ab12cd34");
        assert_eq!(entries[0]["origin"], "composer");
        assert_eq!(entries[0]["file_name"], "D:\\work\\page.txt");
        assert_eq!(entries[0]["timestamp"], WHEN);
        assert_eq!(entries[0]["created_at"], WHEN + 1);
        assert_eq!(entries[1]["record"], "deleted_file");
        assert_eq!(entries[1]["git_path"], "old.txt");
        assert_eq!(entries[1]["deleted_at"], WHEN);
    }

    #[test]
    fn transcripts_outputs_and_workspaces_are_read_from_their_files() {
        let mut lines = Vec::new();
        for line in [
            json!({"role": "user", "message": {"content": [{"type": "text", "text": "add a page"}]}}),
            json!({"role": "assistant", "message": {"content": [
                {"type": "text", "text": "I will"},
                {"type": "tool_use", "name": "Shell", "input": {"command": "dir", "description": "list"}},
                {"type": "tool_use", "name": "Write", "input": {"path": "D:\\work\\page.txt", "contents": "x"}},
                {"type": "text", "text": "done"}]}}),
            json!({"type": "turn_ended", "status": "success"}),
        ] {
            lines.extend_from_slice(line.to_string().as_bytes());
            lines.push(b'\n');
        }
        lines.extend_from_slice(b"not json\n");
        let said = GrokBuildTranscripts
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.cursor\\projects\\d-work\\agent-transcripts\\conv-1\\conv-1.jsonl",
                lines,
            )])
            .unwrap();
        crate::assert_declared_fields("grok_build_transcripts", &TRANSCRIPT_FIELDS, &said);
        assert_eq!(said.len(), 4);
        assert_eq!(said[0]["project"], "d-work");
        assert_eq!(said[0]["conversation_id"], "conv-1");
        assert_eq!(said[0]["role"], "user");
        assert_eq!(said[0]["text"], "add a page");
        assert_eq!(said[0]["tool_calls"], Value::Null);
        assert_eq!(said[1]["text"], "I will\ndone");
        assert_eq!(said[1]["tool_calls"][0]["name"], "Shell");
        assert_eq!(said[1]["commands"], json!(["dir"]));
        assert_eq!(said[1]["file_paths"], json!(["D:\\work\\page.txt"]));
        assert_eq!(said[2]["type"], "turn_ended");
        assert_eq!(said[2]["status"], "success");
        assert_eq!(said[3]["raw"], "not json");

        let outputs = GrokBuildToolOutputs
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.cursor\\projects\\d-work\\agent-tools\\out-1.txt",
                b"abc".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("grok_build_tool_outputs", &OUTPUT_FIELDS, &outputs);
        assert_eq!(outputs[0]["project"], "d-work");
        assert_eq!(outputs[0]["name"], "out-1.txt");
        assert_eq!(outputs[0]["text"], "abc");

        let spaces = GrokBuildWorkspaces
            .parse(&[
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\AppData\\Roaming\\Cursor\\User\\workspaceStorage\\0a1b\\workspace.json",
                    br#"{"folder":"file:///d%3A/work"}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\AppData\\Roaming\\Cursor\\User\\workspaceStorage\\0c2d\\workspace.json",
                    br#"{"workspace":"file:///d%3A/two.code-workspace"}"#.to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("grok_build_workspaces", &WORKSPACE_FIELDS, &spaces);
        assert_eq!(spaces[0]["workspace_id"], "0a1b");
        assert_eq!(spaces[0]["folder"], "file:///d%3A/work");
        assert_eq!(spaces[0]["content"], Value::Null);
        assert_eq!(spaces[1]["folder"], Value::Null);
        assert_eq!(
            spaces[1]["content"]["workspace"],
            "file:///d%3A/two.code-workspace"
        );
    }
}
