//! What Claude Code and Codex keep besides their transcripts: Codex's
//! databases, and the files Claude Code sets beside a session. See
//! `ai_tools` for the transcripts themselves.
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental, as the transcripts' are. Every artifact's entries begin
//! with `source`, `username` and `user_sid` and end with `error`. Times
//! are UTC epoch milliseconds. A column a database does not have, and a
//! field a file does not have, is given as null.
//!
//! `codex_threads`: one entry for each session Codex knows of, from the
//! `threads` table of `state_*.sqlite`. Much of it is in no transcript in
//! one place: the name and title, the repository, how commands were
//! approved and what the sandbox allowed.
//!   thread_id, name, title, preview, first_user_message
//!   created_at, updated_at, recency_at
//!   cwd, rollout_path   the folder, and the session's transcript
//!   session_source      the table's `source` column, as stored
//!   thread_source, originator, cli_version
//!   model_provider, model, reasoning_effort
//!   approval_mode, sandbox_policy, memory_mode, history_mode
//!   tokens_used, has_user_event, archived, archived_at, is_pinned
//!   git_sha, git_branch, git_origin_url
//!   agent_nickname, agent_role, agent_path
//!   parent_thread_id, spawn_status
//!                       the session that started this one as a helper,
//!                       from `thread_spawn_edges`
//!   attached_thread_parent_id, project_id, thread_section_id,
//!   section_position, section_entered_at, daybreak_enabled
//!   creator_user_id, creator_account_id
//!
//! `codex_turns`: one entry for each turn of a session, from the
//! `thread_turns` table of `thread_history_*.sqlite`. Only newer versions
//! of Codex keep it.
//!   thread_id, turn_id, root_turn_id, rollout_ordinal, status
//!   turn_error          what went wrong, as stored
//!   started_at, completed_at, duration_ms
//!   first_user_item_id, final_agent_item_id
//!   rollout_byte_offset, rollout_end_ordinal, rollout_end_byte_offset
//!   items               how many rows of `thread_items` are this turn's
//!
//! `codex_logs`: the program's own log, from the `logs` table of
//! `logs_*.sqlite`.
//!   id, timestamp, level, target, message, module_path, file, line,
//!   thread_id, process_uuid, estimated_bytes
//!
//! `claude_code_file_history`: the copy Claude Code keeps of a file
//! before it changes it, under `file-history`, one folder to a session.
//! The copy's name does not say which file it is of; the session's
//! transcript does, so the transcripts are read with the copies.
//!   state               kept: the copy is there and a transcript names
//!                       it. kept_unnamed: it is there and no transcript
//!                       read names it. missing: a transcript names it and
//!                       it is not there, as when Claude Code has cleared
//!                       older copies away. none_taken: a transcript
//!                       records versions of a file with no copy, as it
//!                       does for a file that was not yet there. There is
//!                       one such entry to a file and session.
//!   session_id, backup_name, file_hash, version
//!   versions_without_copy
//!                       for none_taken, the versions so recorded
//!   file_path           the file the copy is of, as the transcript
//!                       writes it
//!   real_parent_dir, backup_time
//!   named_in            the first transcript that names it
//!   times_named         how many lines name it
//!   size, created, modified, accessed, changed, sha256
//!                       of the copy itself
//!
//! `claude_code_tool_results`: what a tool gave back that was too long
//! for the transcript, kept whole in a session's `tool-results` folder.
//!   path                where the output is kept, or was
//!   state               kept, kept_unnamed or missing, as above
//!   project, session_id, name, extension
//!   tool_use_id, recorded_size
//!                       where a transcript line records that the output
//!                       was put in this file: the call it answers, and
//!                       the size it says
//!   named_in, line, timestamp
//!                       the first transcript line that names the file
//!   times_named         how many lines do
//!   size, created, modified, accessed, changed, sha256
//!   is_text, text       the output itself, where it is text
//!
//! `claude_code_running_sessions`: the file Claude Code keeps for each
//! session it has running, under `sessions`, named by process id. One
//! left behind says a session did not end cleanly.
//!   pid, session_id, name, name_source, name_since, kind, entrypoint,
//!   version, cwd, status, status_updated_at, started_at, updated_at
//!   proc_start          when the process began, as stored
//!   pid_domain, messaging_socket_path, peer_protocol, peer_features,
//!   asks_for_converted_skills
//!   other               whatever else the file holds, as stored
//!   file_created, file_modified

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};

use forensickle_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ai_tools::{blank, file_stem, put, time_of};
use crate::app_databases::{AppDatabase, Entry, Give};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// A time kept as seconds or as milliseconds since 1970. Codex keeps
/// both, in columns that do not always say which.
fn epoch(value: Option<i64>) -> Option<i64> {
    value
        .filter(|v| *v > 0)
        .map(|v| if v >= 100_000_000_000 { v } else { v * 1000 })
}

/// The time of a row that may have it in milliseconds, in seconds or in
/// both: the finer is taken.
fn finer(row: &Row<'_>, in_ms: &str, in_seconds: &str) -> Option<i64> {
    epoch(row.integer(in_ms)).or_else(|| epoch(row.integer(in_seconds)))
}

fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|value| value != 0)
}

fn whole(row: &Row<'_>, column: &str) -> Value {
    match row.cell(column) {
        Some(Cell::Integer(value)) => json!(value),
        Some(Cell::Real(value)) => json!(value),
        Some(Cell::Text(text)) => json!(text),
        _ => Value::Null,
    }
}

const THREAD_FIELDS: [&str; 46] = [
    "source",
    "username",
    "user_sid",
    "thread_id",
    "name",
    "title",
    "preview",
    "first_user_message",
    "created_at",
    "updated_at",
    "recency_at",
    "cwd",
    "rollout_path",
    "session_source",
    "thread_source",
    "originator",
    "cli_version",
    "model_provider",
    "model",
    "reasoning_effort",
    "approval_mode",
    "sandbox_policy",
    "memory_mode",
    "history_mode",
    "tokens_used",
    "has_user_event",
    "archived",
    "archived_at",
    "is_pinned",
    "git_sha",
    "git_branch",
    "git_origin_url",
    "agent_nickname",
    "agent_role",
    "agent_path",
    "parent_thread_id",
    "spawn_status",
    "attached_thread_parent_id",
    "project_id",
    "thread_section_id",
    "section_position",
    "section_entered_at",
    "daybreak_enabled",
    "creator_user_id",
    "creator_account_id",
    "error",
];

/// Columns of `threads` given under their own names, as text.
const THREAD_TEXT: [&str; 26] = [
    "name",
    "title",
    "preview",
    "first_user_message",
    "cwd",
    "rollout_path",
    "thread_source",
    "originator",
    "cli_version",
    "model_provider",
    "model",
    "reasoning_effort",
    "approval_mode",
    "sandbox_policy",
    "memory_mode",
    "history_mode",
    "git_sha",
    "git_branch",
    "git_origin_url",
    "agent_nickname",
    "agent_role",
    "agent_path",
    "attached_thread_parent_id",
    "project_id",
    "thread_section_id",
    "creator_user_id",
];

fn threads(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let mut started_by: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    if database.has_table("thread_spawn_edges") {
        database.rows("thread_spawn_edges", &mut |_, row| {
            if let Some(child) = row.string("child_thread_id") {
                started_by.insert(
                    child,
                    (row.string("parent_thread_id"), row.string("status")),
                );
            }
            Ok(())
        })?;
    }
    database.rows("threads", &mut |_, row| {
        let mut entry = blank();
        let id = row.string("id");
        for column in THREAD_TEXT {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(
            &mut entry,
            "creator_account_id",
            json!(row.string("creator_account_id")),
        );
        put(&mut entry, "session_source", json!(row.string("source")));
        put(
            &mut entry,
            "created_at",
            json!(finer(row, "created_at_ms", "created_at")),
        );
        put(
            &mut entry,
            "updated_at",
            json!(finer(row, "updated_at_ms", "updated_at")),
        );
        put(
            &mut entry,
            "recency_at",
            json!(finer(row, "recency_at_ms", "recency_at")),
        );
        put(
            &mut entry,
            "archived_at",
            json!(epoch(row.integer("archived_at"))),
        );
        put(
            &mut entry,
            "section_entered_at",
            json!(epoch(row.integer("section_entered_at_ms"))),
        );
        put(&mut entry, "tokens_used", whole(row, "tokens_used"));
        put(
            &mut entry,
            "section_position",
            whole(row, "section_position"),
        );
        for column in [
            "has_user_event",
            "archived",
            "is_pinned",
            "daybreak_enabled",
        ] {
            put(&mut entry, column, json!(flag(row, column)));
        }
        if let Some((parent, status)) = id.as_ref().and_then(|id| started_by.get(id)) {
            put(&mut entry, "parent_thread_id", json!(parent));
            put(&mut entry, "spawn_status", json!(status));
        }
        put(&mut entry, "thread_id", json!(id));
        give(entry)
    })
}

const TURN_FIELDS: [&str; 19] = [
    "source",
    "username",
    "user_sid",
    "thread_id",
    "turn_id",
    "root_turn_id",
    "rollout_ordinal",
    "status",
    "turn_error",
    "started_at",
    "completed_at",
    "duration_ms",
    "first_user_item_id",
    "final_agent_item_id",
    "rollout_byte_offset",
    "rollout_end_ordinal",
    "rollout_end_byte_offset",
    "items",
    "error",
];

fn turns(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let mut items: HashMap<(String, String), u64> = HashMap::new();
    let counted = database.has_table("thread_items");
    if counted {
        database.rows("thread_items", &mut |_, row| {
            if let (Some(thread), Some(turn)) = (row.string("thread_id"), row.string("turn_id")) {
                *items.entry((thread, turn)).or_default() += 1;
            }
            Ok(())
        })?;
    }
    database.rows("thread_turns", &mut |_, row| {
        let mut entry = blank();
        let thread = row.string("thread_id");
        let turn = row.string("turn_id");
        for column in [
            "root_turn_id",
            "status",
            "first_user_item_id",
            "final_agent_item_id",
        ] {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(&mut entry, "turn_error", json!(row.string("error_json")));
        for column in [
            "rollout_ordinal",
            "duration_ms",
            "rollout_byte_offset",
            "rollout_end_ordinal",
            "rollout_end_byte_offset",
        ] {
            put(&mut entry, column, whole(row, column));
        }
        put(
            &mut entry,
            "started_at",
            json!(epoch(row.integer("started_at"))),
        );
        put(
            &mut entry,
            "completed_at",
            json!(epoch(row.integer("completed_at"))),
        );
        if counted {
            let count = match (&thread, &turn) {
                (Some(thread), Some(turn)) => items
                    .get(&(thread.clone(), turn.clone()))
                    .copied()
                    .unwrap_or(0),
                _ => 0,
            };
            put(&mut entry, "items", json!(count));
        }
        put(&mut entry, "thread_id", json!(thread));
        put(&mut entry, "turn_id", json!(turn));
        give(entry)
    })
}

const LOG_FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "id",
    "timestamp",
    "level",
    "target",
    "message",
    "module_path",
    "file",
    "line",
    "thread_id",
    "process_uuid",
    "estimated_bytes",
    "error",
];

fn logs(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("logs", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "id", json!(row.integer("id")));
        // Seconds, and the billionths of a second after them.
        let timestamp = row.integer("ts").filter(|s| *s > 0).map(|seconds| {
            seconds * 1000 + row.integer("ts_nanos").unwrap_or(0).clamp(0, 999_999_999) / 1_000_000
        });
        put(&mut entry, "timestamp", json!(timestamp));
        put(
            &mut entry,
            "message",
            json!(row.string("feedback_log_body")),
        );
        for column in [
            "level",
            "target",
            "module_path",
            "file",
            "thread_id",
            "process_uuid",
        ] {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(&mut entry, "line", whole(row, "line"));
        put(&mut entry, "estimated_bytes", whole(row, "estimated_bytes"));
        give(entry)
    })
}

pub static CODEX_THREADS: AppDatabase = AppDatabase {
    id: "codex_threads",
    fields: &THREAD_FIELDS,
    read: threads,
    streamed: false,
};
pub static CODEX_TURNS: AppDatabase = AppDatabase {
    id: "codex_turns",
    fields: &TURN_FIELDS,
    read: turns,
    streamed: false,
};
pub static CODEX_LOGS: AppDatabase = AppDatabase {
    id: "codex_logs",
    fields: &LOG_FIELDS,
    read: logs,
    streamed: true,
};

/// A path with one kind of slash and one case, to be compared.
fn plain(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// A path's parts after the folder named, and what came before it: the
/// folder Claude Code keeps everything in.
fn under<'p>(path: &'p str, folder: &str) -> Option<(String, Vec<&'p str>)> {
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    let at = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case(folder))?;
    Some((plain(&parts[..at].join("\\")), parts[at + 1..].to_vec()))
}

/// The folder a transcript is kept under, and the session it is of: the
/// file's own name, or for a helper's the folder it is under.
fn transcript_of(path: &str) -> Option<(String, String)> {
    if !path.to_ascii_lowercase().ends_with(".jsonl") {
        return None;
    }
    let (root, parts) = under(path, "projects")?;
    let session = match parts.as_slice() {
        [_project, file] => file_stem(file)?,
        [_project, session, ..] => session,
        _ => return None,
    };
    Some((root, session.to_lowercase()))
}

/// The size and SHA-256 of a source, and its bytes where they are asked
/// for.
fn hashed(source: &SourceFile, keep: bool) -> Result<(u64, String, Vec<u8>), String> {
    let mut reader = BufReader::new(source.open().map_err(|e| e.to_string())?);
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut kept = Vec::new();
    loop {
        let bytes = reader.fill_buf().map_err(|e| e.to_string())?;
        if bytes.is_empty() {
            break;
        }
        hash.update(bytes);
        if keep {
            kept.extend_from_slice(bytes);
        }
        let read = bytes.len();
        size += read as u64;
        reader.consume(read);
    }
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((size, digest, kept))
}

fn put_file(entry: &mut Entry, source: &SourceFile, keep: bool) -> Option<Vec<u8>> {
    put(entry, "created", json!(source.created));
    put(entry, "modified", json!(source.modified));
    put(entry, "accessed", json!(source.accessed));
    put(entry, "changed", json!(source.changed));
    match hashed(source, keep) {
        Ok((size, digest, bytes)) => {
            put(entry, "size", json!(source.size.unwrap_or(size)));
            put(entry, "sha256", json!(digest));
            Some(bytes)
        }
        Err(reason) => {
            put(entry, "error", json!(reason));
            None
        }
    }
}

/// Gives each line of a transcript that has one of `marks` in it, read
/// as JSON, with its number from 1 and as it is written. Most lines of a
/// transcript are of no interest here and are not read as JSON at all.
fn marked_lines(
    source: &SourceFile,
    marks: &[&str],
    each: &mut dyn FnMut(u64, &Value, &str),
) -> Result<(), ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut reader = BufReader::new(source.open().map_err(io)?);
    let mut bytes = Vec::new();
    let mut number = 0u64;
    loop {
        bytes.clear();
        if reader.read_until(b'\n', &mut bytes).map_err(io)? == 0 {
            return Ok(());
        }
        number += 1;
        let line = String::from_utf8_lossy(&bytes);
        if !marks.iter().any(|mark| line.contains(mark)) {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
            each(number, &value, &line);
        }
    }
}

/// What a transcript says of a copy.
struct Named {
    file_path: Option<String>,
    version: Option<i64>,
    real_parent_dir: Option<String>,
    backup_time: Option<i64>,
    named_in: String,
    times: u64,
    username_of: usize,
    /// For a file recorded with no copy: the versions so recorded.
    versions: std::collections::BTreeSet<i64>,
}

const FILE_HISTORY_FIELDS: [&str; 21] = [
    "source",
    "username",
    "user_sid",
    "state",
    "session_id",
    "backup_name",
    "file_hash",
    "version",
    "versions_without_copy",
    "file_path",
    "real_parent_dir",
    "backup_time",
    "named_in",
    "times_named",
    "size",
    "created",
    "modified",
    "accessed",
    "changed",
    "sha256",
    "error",
];

pub struct ClaudeCodeFileHistory;

impl ClaudeCodeFileHistory {
    fn put_named(entry: &mut Entry, named: &Named) {
        put(entry, "file_path", json!(named.file_path));
        put(entry, "real_parent_dir", json!(named.real_parent_dir));
        put(entry, "backup_time", json!(named.backup_time));
        put(entry, "named_in", json!(named.named_in));
        put(entry, "times_named", json!(named.times));
    }
}

impl Parser for ClaudeCodeFileHistory {
    fn artifact_id(&self) -> &'static str {
        "claude_code_file_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FILE_HISTORY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // What the transcripts say: of a copy, by where it is kept, its
        // session and its name; and of a version with no copy, by the
        // file and the version.
        let mut named: BTreeMap<(String, String, String), Named> = BTreeMap::new();
        let mut none: BTreeMap<(String, String, String), Named> = BTreeMap::new();
        for (index, source) in sources.iter().enumerate() {
            let Some((root, session)) = transcript_of(&source.original_path) else {
                continue;
            };
            let mut note = |path: Option<&str>, backup: &Value| {
                let version = backup.get("version").and_then(Value::as_i64);
                let said = Named {
                    file_path: path.map(str::to_string),
                    version,
                    real_parent_dir: backup
                        .get("realParentDir")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    backup_time: backup.get("backupTime").and_then(time_of),
                    named_in: source.original_path.clone(),
                    times: 1,
                    username_of: index,
                    versions: version.into_iter().collect(),
                };
                match backup.get("backupFileName").and_then(Value::as_str) {
                    Some(name) => {
                        named
                            .entry((root.clone(), session.clone(), name.to_lowercase()))
                            .and_modify(|known| known.times += 1)
                            .or_insert(said);
                    }
                    None => {
                        let key = (
                            root.clone(),
                            session.clone(),
                            path.unwrap_or_default().to_string(),
                        );
                        none.entry(key)
                            .and_modify(|known| {
                                known.times += 1;
                                known.versions.extend(version);
                            })
                            .or_insert(said);
                    }
                }
            };
            marked_lines(source, &["file-history-"], &mut |_, line, _| match line
                .get("type")
                .and_then(Value::as_str)
            {
                Some("file-history-delta") => {
                    if let Some(backup) = line.get("backup").filter(|b| b.is_object()) {
                        note(line.get("trackingPath").and_then(Value::as_str), backup);
                    }
                }
                Some("file-history-snapshot") => {
                    let tracked = line
                        .get("snapshot")
                        .and_then(|snapshot| snapshot.get("trackedFileBackups"))
                        .and_then(Value::as_object);
                    for (path, backup) in tracked.into_iter().flatten() {
                        if backup.is_object() {
                            note(Some(path), backup);
                        }
                    }
                }
                _ => {}
            })?;
        }

        let mut entries = Vec::new();
        let mut found = std::collections::HashSet::new();
        for source in sources {
            if transcript_of(&source.original_path).is_some() {
                continue;
            }
            let Some((root, parts)) = under(&source.original_path, "file-history") else {
                continue;
            };
            let [session, name] = parts.as_slice() else {
                continue;
            };
            let mut entry = blank(source, &FILE_HISTORY_FIELDS);
            put(&mut entry, "session_id", json!(session));
            put(&mut entry, "backup_name", json!(name));
            let (hash, version) = match name.rsplit_once("@v") {
                Some((hash, version)) => (hash, version.parse::<i64>().ok()),
                None => (*name, None),
            };
            put(&mut entry, "file_hash", json!(hash));
            put(&mut entry, "version", json!(version));
            let key = (root, session.to_lowercase(), name.to_lowercase());
            match named.get(&key) {
                Some(said) => {
                    put(&mut entry, "state", json!("kept"));
                    Self::put_named(&mut entry, said);
                }
                None => put(&mut entry, "state", json!("kept_unnamed")),
            }
            found.insert(key);
            put_file(&mut entry, source, false);
            entries.push(Value::Object(entry));
        }
        // What a transcript names and is not there, and the versions it
        // records with no copy.
        for (key, said) in &named {
            if found.contains(key) {
                continue;
            }
            let mut entry = blank(&sources[said.username_of], &FILE_HISTORY_FIELDS);
            put(&mut entry, "state", json!("missing"));
            put(&mut entry, "session_id", json!(key.1));
            put(&mut entry, "backup_name", json!(key.2));
            put(
                &mut entry,
                "file_hash",
                json!(key
                    .2
                    .rsplit_once("@v")
                    .map_or(key.2.as_str(), |(hash, _)| hash)),
            );
            put(&mut entry, "version", json!(said.version));
            Self::put_named(&mut entry, said);
            entries.push(Value::Object(entry));
        }
        for (key, said) in &none {
            let mut entry = blank(&sources[said.username_of], &FILE_HISTORY_FIELDS);
            put(&mut entry, "state", json!("none_taken"));
            put(&mut entry, "session_id", json!(key.1));
            put(&mut entry, "versions_without_copy", json!(said.versions));
            Self::put_named(&mut entry, said);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

/// What the transcripts say of a kept output.
#[derive(Default)]
struct Mention {
    tool_use_id: Option<String>,
    recorded_size: Option<i64>,
    named_in: Option<String>,
    line: Option<u64>,
    timestamp: Option<i64>,
    times: u64,
    from: usize,
    /// A line records the whole path the output was put at.
    recorded: bool,
}

/// Notes that a line names an output, and gives what is known of it.
fn name_it<'m>(
    said: &'m mut BTreeMap<String, Mention>,
    path: String,
    transcript: (usize, &str),
    number: u64,
    timestamp: Option<i64>,
) -> &'m mut Mention {
    let mention = said.entry(path).or_default();
    if mention.times == 0 {
        mention.named_in = Some(transcript.1.to_string());
        mention.line = Some(number);
        mention.timestamp = timestamp;
        mention.from = transcript.0;
    }
    mention.times += 1;
    mention
}

const TOOL_RESULT_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "path",
    "state",
    "project",
    "session_id",
    "name",
    "extension",
    "tool_use_id",
    "recorded_size",
    "named_in",
    "line",
    "timestamp",
    "times_named",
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

pub struct ClaudeCodeToolResults;

/// A kept output's project, session and name, from where it is.
fn result_place(path: &str) -> Option<(String, String, String)> {
    let (_, parts) = under(path, "projects")?;
    match parts.as_slice() {
        [project, session, folder, name] if folder.eq_ignore_ascii_case("tool-results") => {
            Some((project.to_string(), session.to_string(), name.to_string()))
        }
        _ => None,
    }
}

impl ClaudeCodeToolResults {
    fn place(entry: &mut Entry, path: &str) {
        put(entry, "path", json!(path));
        if let Some((project, session, name)) = result_place(path) {
            put(
                entry,
                "extension",
                json!(name
                    .rsplit_once('.')
                    .map(|(_, ending)| ending.to_lowercase())),
            );
            put(entry, "project", json!(project));
            put(entry, "session_id", json!(session));
            put(entry, "name", json!(name));
        }
    }

    fn mention(entry: &mut Entry, said: &Mention) {
        put(entry, "tool_use_id", json!(said.tool_use_id));
        put(entry, "recorded_size", json!(said.recorded_size));
        put(entry, "named_in", json!(said.named_in));
        put(entry, "line", json!(said.line));
        put(entry, "timestamp", json!(said.timestamp));
        put(entry, "times_named", json!(said.times));
    }
}

impl Parser for ClaudeCodeToolResults {
    fn artifact_id(&self) -> &'static str {
        "claude_code_tool_results"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TOOL_RESULT_FIELDS
    }

    // Not streamed: a streamed artifact is given its sources one at a
    // time, and an output is joined to the transcript that names it.
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let sink: &mut Sink<'_> = &mut |entry| {
            entries.push(entry);
            Ok(())
        };
        // The outputs kept, by where they are kept and by session, so a
        // line's words can be searched for the names of its own session's.
        let mut kept: HashMap<String, usize> = HashMap::new();
        let mut of_session: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
        for (index, source) in sources.iter().enumerate() {
            if transcript_of(&source.original_path).is_some() {
                continue;
            }
            let Some((_, session, name)) = result_place(&source.original_path) else {
                continue;
            };
            let Some((root, _)) = under(&source.original_path, "projects") else {
                continue;
            };
            kept.insert(plain(&source.original_path), index);
            of_session
                .entry((root, session.to_lowercase()))
                .or_default()
                .push((name, plain(&source.original_path)));
        }
        let mut said: BTreeMap<String, Mention> = BTreeMap::new();
        for (index, source) in sources.iter().enumerate() {
            let Some(key) = transcript_of(&source.original_path) else {
                continue;
            };
            let names = of_session.get(&key);
            marked_lines(
                source,
                &["tool-results", "persistedOutputPath"],
                &mut |number, line, written| {
                    let timestamp = line.get("timestamp").and_then(time_of);
                    let transcript = (index, source.original_path.as_str());
                    let recorded = line
                        .get("toolUseResult")
                        .and_then(|result| result.get("persistedOutputPath"))
                        .and_then(Value::as_str)
                        .map(plain);
                    if let Some(path) = &recorded {
                        let mention =
                            name_it(&mut said, path.clone(), transcript, number, timestamp);
                        mention.recorded = true;
                        mention.recorded_size = line
                            .get("toolUseResult")
                            .and_then(|result| result.get("persistedOutputSize"))
                            .and_then(Value::as_i64);
                        mention.tool_use_id = line
                            .get("message")
                            .and_then(|message| message.get("content"))
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .find_map(|part| part.get("tool_use_id").and_then(Value::as_str))
                            .map(str::to_string);
                    }
                    for (file, path) in names.into_iter().flatten() {
                        if recorded.as_ref() != Some(path) && written.contains(file.as_str()) {
                            name_it(&mut said, path.clone(), transcript, number, timestamp);
                        }
                    }
                },
            )?;
        }

        for (index, source) in sources.iter().enumerate() {
            if kept.get(&plain(&source.original_path)) != Some(&index) {
                continue;
            }
            let mut entry = blank(source, &TOOL_RESULT_FIELDS);
            Self::place(&mut entry, &source.original_path);
            match said.get(&plain(&source.original_path)) {
                Some(mention) => {
                    put(&mut entry, "state", json!("kept"));
                    Self::mention(&mut entry, mention);
                }
                None => put(&mut entry, "state", json!("kept_unnamed")),
            }
            if let Some(bytes) = put_file(&mut entry, source, true) {
                match String::from_utf8(bytes) {
                    Ok(text) => {
                        put(&mut entry, "is_text", json!(true));
                        put(&mut entry, "text", json!(text));
                    }
                    Err(_) => put(&mut entry, "is_text", json!(false)),
                }
            }
            sink(Value::Object(entry))?;
        }
        // An output a transcript says was kept, and is not there. Only a
        // line that records the whole path can say so.
        for (path, mention) in &said {
            if kept.contains_key(path) || !mention.recorded {
                continue;
            }
            let mut entry = blank(&sources[mention.from], &TOOL_RESULT_FIELDS);
            Self::place(&mut entry, path);
            put(&mut entry, "state", json!("missing"));
            Self::mention(&mut entry, mention);
            sink(Value::Object(entry))?;
        }
        Ok(entries)
    }
}

const RUNNING_FIELDS: [&str; 26] = [
    "source",
    "username",
    "user_sid",
    "pid",
    "session_id",
    "name",
    "name_source",
    "name_since",
    "kind",
    "entrypoint",
    "version",
    "cwd",
    "status",
    "status_updated_at",
    "started_at",
    "updated_at",
    "proc_start",
    "pid_domain",
    "messaging_socket_path",
    "peer_protocol",
    "peer_features",
    "asks_for_converted_skills",
    "other",
    "file_created",
    "file_modified",
    "error",
];

/// A session file's fields, and what each is given as.
const RUNNING_AS_STORED: [(&str, &str); 15] = [
    ("pid", "pid"),
    ("sessionId", "session_id"),
    ("name", "name"),
    ("nameSource", "name_source"),
    ("kind", "kind"),
    ("entrypoint", "entrypoint"),
    ("version", "version"),
    ("cwd", "cwd"),
    ("status", "status"),
    ("procStart", "proc_start"),
    ("pidDomain", "pid_domain"),
    ("messagingSocketPath", "messaging_socket_path"),
    ("peerProtocol", "peer_protocol"),
    ("peerFeatures", "peer_features"),
    ("asksForConvertedSkills", "asks_for_converted_skills"),
];
const RUNNING_TIMES: [(&str, &str); 4] = [
    ("nameSince", "name_since"),
    ("statusUpdatedAt", "status_updated_at"),
    ("startedAt", "started_at"),
    ("updatedAt", "updated_at"),
];

pub struct ClaudeCodeRunningSessions;

impl Parser for ClaudeCodeRunningSessions {
    fn artifact_id(&self) -> &'static str {
        "claude_code_running_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &RUNNING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &RUNNING_FIELDS);
            put(&mut entry, "file_created", json!(source.created));
            put(&mut entry, "file_modified", json!(source.modified));
            let read = crate::lnk::bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("not JSON: {e}"))
                });
            match read {
                Err(reason) => put(&mut entry, "error", json!(reason)),
                Ok(Value::Object(mut held)) => {
                    for (stored, field) in RUNNING_AS_STORED {
                        if let Some(value) = held.remove(stored) {
                            put(&mut entry, field, value);
                        }
                    }
                    for (stored, field) in RUNNING_TIMES {
                        if let Some(value) = held.remove(stored) {
                            put(&mut entry, field, json!(time_of(&value)));
                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const AT: &str = "2024-03-01T10:20:30.250Z";
    const HOME: &str = "C:\\Users\\ada\\.claude";

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn lines(all: &[Value]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in all {
            out.extend_from_slice(line.to_string().as_bytes());
            out.push(b'\n');
        }
        out
    }

    fn parsed(artifact: &AppDatabase, path: &str, raw: Vec<u8>) -> Vec<Value> {
        let entries = artifact
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields(artifact.id, artifact.fields, &entries);
        entries
    }

    #[test]
    fn a_thread_is_read_with_the_session_that_started_it() {
        let raw = database(&[
            (
                "threads",
                "CREATE TABLE threads(id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, \
                 updated_at INTEGER, source TEXT, cwd TEXT, title TEXT, approval_mode TEXT, \
                 tokens_used INTEGER, archived INTEGER, git_origin_url TEXT, agent_role TEXT, \
                 created_at_ms INTEGER, name TEXT)",
                vec![
                    (
                        1,
                        vec![
                            text("thread-1"),
                            text("C:\\Users\\ada\\.codex\\sessions\\r1.jsonl"),
                            V::Integer(WHEN / 1000),
                            V::Integer(WHEN / 1000 + 60),
                            text("vscode"),
                            text("D:\\work\\site"),
                            text("Add a page"),
                            text("on-request"),
                            V::Integer(1200),
                            V::Integer(0),
                            text("https://example.com/site.git"),
                            V::Null,
                            V::Integer(WHEN),
                            text("Site"),
                        ],
                    ),
                    (
                        2,
                        vec![
                            text("thread-2"),
                            V::Null,
                            V::Integer(WHEN / 1000),
                            V::Null,
                            text("{\"subagent\":\"review\"}"),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Integer(1),
                            V::Null,
                            text("reviewer"),
                            V::Null,
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "thread_spawn_edges",
                "CREATE TABLE thread_spawn_edges(parent_thread_id TEXT, child_thread_id TEXT PRIMARY KEY, status TEXT)",
                vec![(1, vec![text("thread-1"), text("thread-2"), text("open")])],
            ),
        ]);
        let entries = parsed(
            &CODEX_THREADS,
            "C:\\Users\\ada\\.codex\\state_5.sqlite",
            raw,
        );
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["thread_id"], "thread-1");
        // The finer of the two times kept is the one given.
        assert_eq!(first["created_at"], WHEN);
        assert_eq!(first["updated_at"], (WHEN / 1000 + 60) * 1000);
        assert_eq!(first["session_source"], "vscode");
        assert_eq!(first["approval_mode"], "on-request");
        assert_eq!(first["tokens_used"], 1200);
        assert_eq!(first["archived"], false);
        assert_eq!(first["git_origin_url"], "https://example.com/site.git");
        assert_eq!(first["parent_thread_id"], Value::Null);
        // A column this database does not have.
        assert_eq!(first["model"], Value::Null);
        let second = &entries[1];
        assert_eq!(second["created_at"], WHEN / 1000 * 1000);
        assert_eq!(second["updated_at"], Value::Null);
        assert_eq!(second["archived"], true);
        assert_eq!(second["agent_role"], "reviewer");
        assert_eq!(second["parent_thread_id"], "thread-1");
        assert_eq!(second["spawn_status"], "open");
    }

    #[test]
    fn a_turn_is_read_with_how_many_items_it_has() {
        let raw = database(&[
            (
                "thread_turns",
                "CREATE TABLE thread_turns(thread_id TEXT, turn_id TEXT, rollout_ordinal INTEGER, \
                 status TEXT, error_json TEXT, started_at INTEGER, completed_at INTEGER, \
                 duration_ms INTEGER, first_user_item_id TEXT, final_agent_item_id TEXT, \
                 PRIMARY KEY (thread_id, turn_id))",
                vec![
                    (
                        1,
                        vec![
                            text("thread-1"),
                            text("turn-1"),
                            V::Integer(4),
                            text("completed"),
                            V::Null,
                            V::Integer(WHEN / 1000),
                            V::Integer(WHEN / 1000 + 9),
                            V::Integer(9000),
                            text("item-1"),
                            text("item-2"),
                        ],
                    ),
                    (
                        2,
                        vec![
                            text("thread-1"),
                            text("turn-2"),
                            V::Integer(9),
                            text("failed"),
                            text("{\"message\":\"made up\"}"),
                            V::Null,
                            V::Null,
                            V::Null,
                            text("item-3"),
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "thread_items",
                "CREATE TABLE thread_items(thread_id TEXT, turn_id TEXT, item_id TEXT, item_json TEXT)",
                vec![
                    (1, vec![text("thread-1"), text("turn-1"), text("item-1"), text("{}")]),
                    (2, vec![text("thread-1"), text("turn-1"), text("item-2"), text("{}")]),
                    (3, vec![text("thread-1"), text("turn-2"), text("item-3"), text("{}")]),
                ],
            ),
        ]);
        let entries = parsed(
            &CODEX_TURNS,
            "C:\\Users\\ada\\.codex\\thread_history_1.sqlite",
            raw,
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["turn_id"], "turn-1");
        assert_eq!(entries[0]["status"], "completed");
        assert_eq!(entries[0]["started_at"], WHEN / 1000 * 1000);
        assert_eq!(entries[0]["completed_at"], (WHEN / 1000 + 9) * 1000);
        assert_eq!(entries[0]["duration_ms"], 9000);
        assert_eq!(entries[0]["items"], 2);
        assert_eq!(entries[0]["turn_error"], Value::Null);
        assert_eq!(entries[1]["turn_error"], "{\"message\":\"made up\"}");
        assert_eq!(entries[1]["started_at"], Value::Null);
        assert_eq!(entries[1]["items"], 1);
        assert_eq!(entries[1]["rollout_byte_offset"], Value::Null);
    }

    #[test]
    fn a_log_line_is_read_with_its_time_to_the_millisecond() {
        let raw = database(&[(
            "logs",
            "CREATE TABLE logs(id INTEGER PRIMARY KEY, ts INTEGER, ts_nanos INTEGER, level TEXT, \
             target TEXT, feedback_log_body TEXT, module_path TEXT, file TEXT, line INTEGER, \
             thread_id TEXT, process_uuid TEXT, estimated_bytes INTEGER)",
            vec![(
                7,
                vec![
                    V::Null,
                    V::Integer(WHEN / 1000),
                    V::Integer(250_999_999),
                    text("INFO"),
                    text("core::run"),
                    text("started"),
                    text("core::run"),
                    text("src\\run.rs"),
                    V::Integer(41),
                    V::Null,
                    text("p-1"),
                    V::Integer(120),
                ],
            )],
        )]);
        let entries = parsed(&CODEX_LOGS, "C:\\Users\\ada\\.codex\\logs_2.sqlite", raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], 7);
        assert_eq!(entries[0]["timestamp"], WHEN);
        assert_eq!(entries[0]["message"], "started");
        assert_eq!(entries[0]["line"], 41);
        assert_eq!(entries[0]["thread_id"], Value::Null);
    }

    #[test]
    fn a_database_without_the_table_says_so() {
        let raw = database(&[(
            "other",
            "CREATE TABLE other(id INTEGER PRIMARY KEY)",
            vec![],
        )]);
        let entries = parsed(&CODEX_LOGS, "C:\\Users\\ada\\.codex\\logs_2.sqlite", raw);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("logs"));
    }

    fn transcript() -> SourceFile {
        let kept = json!({"backupFileName": "0123456789abcdef@v2", "version": 2,
                          "backupTime": AT, "realParentDir": "D:\\work\\site"});
        SourceFile::from_bytes(
            format!("{HOME}\\projects\\D--work-site\\session-1.jsonl"),
            lines(&[
                json!({"type": "user", "timestamp": AT, "message": {"role": "user", "content": "file-history is a word here"}}),
                json!({"type": "file-history-delta", "timestamp": AT, "trackingPath": "page.html", "backup": kept}),
                json!({"type": "file-history-delta", "timestamp": AT, "trackingPath": "new.html",
                       "backup": {"backupFileName": null, "version": 1, "backupTime": AT, "realParentDir": "D:\\work\\site"}}),
                json!({"type": "file-history-snapshot", "snapshot": {"timestamp": AT, "trackedFileBackups": {
                    "new.html": {"backupFileName": null, "version": 4, "backupTime": AT},
                    "page.html": kept,
                    "gone.html": {"backupFileName": "fedcba9876543210@v1", "version": 1, "backupTime": AT, "realParentDir": "D:\\work\\site"}}}}),
            ]),
        )
    }

    #[test]
    fn a_kept_copy_is_joined_to_the_file_it_is_of() {
        let mut copy = SourceFile::from_bytes(
            format!("{HOME}\\file-history\\session-1\\0123456789abcdef@v2"),
            b"abc".to_vec(),
        );
        copy.modified = Some(WHEN);
        let entries = ClaudeCodeFileHistory
            .parse(&[
                transcript(),
                copy,
                SourceFile::from_bytes(
                    format!("{HOME}\\file-history\\session-9\\aaaaaaaaaaaaaaaa@v1"),
                    b"x".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_code_file_history", &FILE_HISTORY_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let kept = &entries[0];
        assert_eq!(kept["state"], "kept");
        assert_eq!(kept["username"], "ada");
        assert_eq!(kept["session_id"], "session-1");
        assert_eq!(kept["backup_name"], "0123456789abcdef@v2");
        assert_eq!(kept["file_hash"], "0123456789abcdef");
        assert_eq!(kept["version"], 2);
        assert_eq!(kept["file_path"], "page.html");
        assert_eq!(kept["real_parent_dir"], "D:\\work\\site");
        assert_eq!(kept["backup_time"], WHEN);
        // Once by the line that records it, once by the list of them.
        assert_eq!(kept["times_named"], 2);
        assert_eq!(kept["size"], 3);
        assert_eq!(kept["modified"], WHEN);
        assert_eq!(
            kept["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[1]["state"], "kept_unnamed");
        assert_eq!(entries[1]["session_id"], "session-9");
        assert_eq!(entries[1]["file_path"], Value::Null);
        let missing = &entries[2];
        assert_eq!(missing["state"], "missing");
        assert_eq!(missing["backup_name"], "fedcba9876543210@v1");
        assert_eq!(missing["file_path"], "gone.html");
        assert_eq!(missing["sha256"], Value::Null);
        assert!(missing["source"]
            .as_str()
            .unwrap()
            .ends_with("session-1.jsonl"));
        let none = &entries[3];
        assert_eq!(none["state"], "none_taken");
        assert_eq!(none["file_path"], "new.html");
        assert_eq!(none["version"], Value::Null);
        assert_eq!(none["versions_without_copy"], json!([1, 4]));
        assert_eq!(none["times_named"], 2);
        assert_eq!(none["backup_name"], Value::Null);
    }

    #[test]
    fn a_kept_output_is_joined_to_the_line_that_names_it() {
        let folder = format!("{HOME}\\projects\\D--work-site\\session-1\\tool-results");
        let talk = SourceFile::from_bytes(
            format!("{HOME}\\projects\\D--work-site\\session-1.jsonl"),
            lines(&[
                json!({"type": "user", "timestamp": AT, "message": {"role": "user", "content": "nothing of note"}}),
                json!({"type": "user", "timestamp": AT,
                       "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call-1", "content": "too long"}]},
                       "toolUseResult": {"persistedOutputPath": format!("{folder}\\out-1.txt"), "persistedOutputSize": 5}}),
                json!({"type": "user", "timestamp": AT,
                       "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call-2", "content": "too long"}]},
                       "toolUseResult": {"persistedOutputPath": format!("{folder}\\out-3.txt"), "persistedOutputSize": 9}}),
                json!({"type": "user", "timestamp": AT, "message": {"role": "user",
                       "content": "see tool-results/out-2.bin and out-1.txt"}}),
            ]),
        );
        let entries = ClaudeCodeToolResults
            .parse(&[
                talk,
                SourceFile::from_bytes(format!("{folder}\\out-1.txt"), b"hello".to_vec()),
                SourceFile::from_bytes(format!("{folder}\\out-2.bin"), vec![0xff, 0xfe, 0x00]),
                SourceFile::from_bytes(format!("{folder}\\out-4.txt"), b"alone".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_code_tool_results", &TOOL_RESULT_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let first = &entries[0];
        assert_eq!(first["state"], "kept");
        assert_eq!(first["project"], "D--work-site");
        assert_eq!(first["session_id"], "session-1");
        assert_eq!(first["name"], "out-1.txt");
        assert_eq!(first["extension"], "txt");
        assert_eq!(first["tool_use_id"], "call-1");
        assert_eq!(first["recorded_size"], 5);
        assert_eq!(first["line"], 2);
        assert_eq!(first["timestamp"], WHEN);
        assert_eq!(first["times_named"], 2);
        assert_eq!(first["size"], 5);
        assert_eq!(first["is_text"], true);
        assert_eq!(first["text"], "hello");
        let second = &entries[1];
        assert_eq!(second["state"], "kept");
        assert_eq!(second["line"], 4);
        assert_eq!(second["tool_use_id"], Value::Null);
        assert_eq!(second["is_text"], false);
        assert_eq!(second["text"], Value::Null);
        assert_eq!(entries[2]["state"], "kept_unnamed");
        assert_eq!(entries[2]["text"], "alone");
        let missing = &entries[3];
        assert_eq!(missing["state"], "missing");
        assert_eq!(missing["name"], "out-3.txt");
        assert_eq!(missing["tool_use_id"], "call-2");
        assert_eq!(missing["recorded_size"], 9);
        assert_eq!(missing["sha256"], Value::Null);
    }

    #[test]
    fn a_running_session_is_read_with_what_else_its_file_holds() {
        let mut file = SourceFile::from_bytes(
            format!("{HOME}\\sessions\\4242.json"),
            json!({"pid": 4242, "sessionId": "session-1", "cwd": "D:\\work\\site", "startedAt": WHEN,
                   "updatedAt": WHEN + 5, "status": "idle", "version": "2.1.0", "kind": "interactive",
                   "procStart": "133538620302500000", "peerFeatures": ["a"], "asksForConvertedSkills": false,
                   "somethingNew": {"x": 1}})
            .to_string()
            .into_bytes(),
        );
        file.modified = Some(WHEN);
        let entries = ClaudeCodeRunningSessions
            .parse(&[
                file,
                SourceFile::from_bytes(format!("{HOME}\\sessions\\7.json"), b"{not json".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_code_running_sessions", &RUNNING_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["pid"], 4242);
        assert_eq!(first["session_id"], "session-1");
        assert_eq!(first["started_at"], WHEN);
        assert_eq!(first["updated_at"], WHEN + 5);
        assert_eq!(first["proc_start"], "133538620302500000");
        assert_eq!(first["peer_features"], json!(["a"]));
        assert_eq!(first["asks_for_converted_skills"], false);
        assert_eq!(first["other"], json!({"somethingNew": {"x": 1}}));
        assert_eq!(first["file_modified"], WHEN);
        assert_eq!(first["name"], Value::Null);
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
    }

    #[test]
    fn a_transcript_is_placed_by_its_session() {
        assert_eq!(
            transcript_of("C:\\Users\\ada\\.claude\\projects\\p\\S1.jsonl"),
            Some(("c:\\users\\ada\\.claude".to_string(), "s1".to_string()))
        );
        assert_eq!(
            transcript_of("C:/Users/ada/.claude/projects/p/S1/subagents/a.jsonl"),
            Some(("c:\\users\\ada\\.claude".to_string(), "s1".to_string()))
        );
        assert_eq!(
            transcript_of("C:\\Users\\ada\\.claude\\projects\\p\\S1\\tool-results\\a.txt"),
            None
        );
        assert_eq!(epoch(Some(1_709_288_430)), Some(1_709_288_430_000));
        assert_eq!(epoch(Some(WHEN)), Some(WHEN));
        assert_eq!(epoch(Some(0)), None);
    }
}
