//! GitHub Copilot's coding agent for the terminal, which keeps what it
//! does under `.copilot` in the user's profile. (Microsoft's Copilot app
//! is another program and is not read here.)
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental. Every artifact's entries begin with `source`, `username`
//! and `user_sid` and end with `error`. Times are UTC epoch milliseconds
//! unless said otherwise.
//!
//! `copilot_cli_events`: each event of each session, from
//! `session-state\<session>\events.jsonl`.
//!   session_id          the folder the file is in
//!   line, id, parent_id, timestamp
//!   type                user.message, assistant.message,
//!                       tool.execution_start, session.start and so on,
//!                       as written
//!   turn_id, interaction_id, message_id, request_id, role, model
//!   text                the event's words (`content`)
//!   transformed_text    a user's message as it was sent on, with what
//!                       the program added to it
//!   tool_call_id, tool_name
//!   arguments           what a tool was given, as stored
//!   tool_requests       the tools a reply asked for: name, id, what
//!                       each was to be given, and why
//!   commands            the command lines among the arguments
//!   file_paths          the paths among them
//!   success, result_text, result_detail
//!                       how a tool ended and what it gave back
//!   error_code, error_message
//!   output_tokens
//!   cwd, git_root, branch, head_commit
//!                       where the session was, at its start or resuming
//!   copilot_version, agent_mode, reasoning_effort, hook_type,
//!   shutdown_type
//!   code_changes        at the end of a session: the files changed and
//!                       the lines added and removed, as stored
//!   other_fields        the names of what else the event holds, which
//!                       is not given here and is in the file
//!   raw                 a line that is not JSON, as written
//!
//! `copilot_cli_sessions`: one entry for each session, from the files in
//! its folder.
//!   session_id
//!   name, user_named, summary, summary_count, cwd, git_root, branch,
//!   created_at, updated_at
//!                       from `workspace.yaml`
//!   first_user_message, origin, archived
//!                       from `vscode.metadata.json`, where the session
//!                       was held in VS Code
//!   events, user_messages, assistant_messages, tool_calls,
//!   commands_run, first_time, last_time, models, copilot_versions
//!                       counted from its events: the lines of its
//!                       record that can be read. A command is counted
//!                       where the record says it was started
//!
//! `copilot_cli_checkpoints`: the summaries the program writes of a
//! session as it goes.
//!   session_id, name, number
//!   size, created, modified, accessed, changed, sha256, is_text, text
//!
//! `copilot_cli_todos`: the list of tasks the program kept for a session,
//! from `session.db`.
//!   session_id, todo_id, title, description, status
//!   created_written, updated_written
//!                       as stored: the database does not say what zone
//!                       they are in
//!   depends_on          the tasks this one waits on
//!
//! `copilot_cli_store`: the program's index of sessions and turns, from
//! `session-store.db`.
//!   record              `session` or `turn`
//!   session_id
//!   cwd, repository, host_type, branch, summary, created_at, updated_at
//!                       of a session
//!   turn_index, user_message, assistant_response, timestamp
//!                       of a turn
//!
//! `copilot_cli_logs`: the log of each time the program ran, a line to an
//! entry.
//!   log, line, text
//!   started_at, pid     from the log's name
//!   timestamp, level, component, message

use std::collections::{BTreeMap, HashMap};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::ai_tool_stores::{file_name, log_text, put_file, under};
use crate::ai_tools::{blank, each_line, put, time_of, written_time};
use crate::app_databases::{AppDatabase, Entry, Give};
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// The session a file under `session-state` is of.
fn session_of(path: &str) -> Option<String> {
    let (_, parts) = under(path, "session-state")?;
    // The folder, not a file straight under `session-state`.
    (parts.len() > 1).then(|| parts[0].to_string())
}

const EVENT_FIELDS: [&str; 41] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "line",
    "id",
    "parent_id",
    "timestamp",
    "type",
    "turn_id",
    "interaction_id",
    "message_id",
    "request_id",
    "role",
    "model",
    "text",
    "transformed_text",
    "tool_call_id",
    "tool_name",
    "arguments",
    "tool_requests",
    "commands",
    "file_paths",
    "success",
    "result_text",
    "result_detail",
    "error_code",
    "error_message",
    "output_tokens",
    "cwd",
    "git_root",
    "branch",
    "head_commit",
    "copilot_version",
    "agent_mode",
    "reasoning_effort",
    "hook_type",
    "shutdown_type",
    "code_changes",
    "other_fields",
    "raw",
];

const EVENT_FIELDS_WITH_ERROR: [&str; 42] = {
    let mut all = [""; 42];
    let mut at = 0;
    while at < 41 {
        all[at] = EVENT_FIELDS[at];
        at += 1;
    }
    all[41] = "error";
    all
};

/// What is under an event's `data`, and what each is given as.
const EVENT_DATA: [(&str, &str); 20] = [
    ("turnId", "turn_id"),
    ("interactionId", "interaction_id"),
    ("messageId", "message_id"),
    ("requestId", "request_id"),
    ("role", "role"),
    ("content", "text"),
    ("transformedContent", "transformed_text"),
    ("toolCallId", "tool_call_id"),
    ("toolName", "tool_name"),
    ("arguments", "arguments"),
    ("toolRequests", "tool_requests"),
    ("success", "success"),
    ("outputTokens", "output_tokens"),
    ("copilotVersion", "copilot_version"),
    ("agentMode", "agent_mode"),
    ("reasoningEffort", "reasoning_effort"),
    ("hookType", "hook_type"),
    ("shutdownType", "shutdown_type"),
    ("codeChanges", "code_changes"),
    ("model", "model"),
];
/// What else under `data` has a field here, by another way.
const EVENT_DATA_ALSO: [&str; 5] = [
    "result",
    "error",
    "context",
    "currentModel",
    "selectedModel",
];

/// The command lines and the paths among what tools were given: an
/// event's own `arguments`, and those of each tool a reply asked for.
fn given<'v>(data: &'v Value, name: &str) -> Vec<&'v str> {
    let own = data.get("arguments").and_then(|given| given.get(name));
    let asked = data
        .get("toolRequests")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |request| request.get("arguments")?.get(name));
    own.into_iter()
        .chain(asked)
        .filter_map(Value::as_str)
        .collect()
}

/// What an event says, for an entry and for a session's counts.
fn event_entry(entry: &mut Entry, line: &Value) {
    put(entry, "id", json!(line.get("id")));
    put(entry, "parent_id", json!(line.get("parentId")));
    put(
        entry,
        "timestamp",
        json!(line.get("timestamp").and_then(time_of)),
    );
    put(entry, "type", json!(line.get("type")));
    let Some(data) = line.get("data").filter(|data| data.is_object()) else {
        return;
    };
    for (stored, field) in EVENT_DATA {
        if let Some(value) = data.get(stored) {
            put(entry, field, value.clone());
        }
    }
    // The model in use is under one of three names, by the kind of event.
    let model = ["model", "currentModel", "selectedModel"]
        .iter()
        .find_map(|name| data.get(*name).filter(|value| value.is_string()));
    put(entry, "model", json!(model));
    put(entry, "commands", json!(given(data, "command")));
    put(entry, "file_paths", json!(given(data, "path")));
    let inner = |outer: &str, name: &str| data.get(outer).and_then(|held| held.get(name));
    for (field, outer, name) in [
        ("result_text", "result", "content"),
        ("result_detail", "result", "detailedContent"),
        ("error_code", "error", "code"),
        ("error_message", "error", "message"),
        ("cwd", "context", "cwd"),
        ("git_root", "context", "gitRoot"),
        ("branch", "context", "branch"),
        ("head_commit", "context", "headCommit"),
    ] {
        if let Some(value) = inner(outer, name) {
            put(entry, field, value.clone());
        }
    }
    let others: Vec<&String> = data
        .as_object()
        .into_iter()
        .flat_map(|held| held.keys())
        .filter(|key| {
            !EVENT_DATA.iter().any(|(stored, _)| stored == key)
                && !EVENT_DATA_ALSO.contains(&key.as_str())
        })
        .collect();
    if !others.is_empty() {
        put(entry, "other_fields", json!(others));
    }
}

pub struct CopilotCliEvents;

impl Parser for CopilotCliEvents {
    fn artifact_id(&self) -> &'static str {
        "copilot_cli_events"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &EVENT_FIELDS_WITH_ERROR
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
            let session = session_of(&source.original_path);
            each_line(source, &mut |number, read, written| {
                let mut entry = blank(source, &EVENT_FIELDS_WITH_ERROR);
                put(&mut entry, "session_id", json!(session));
                put(&mut entry, "line", json!(number));
                count += 1;
                match read {
                    Ok(line) if line.is_object() => event_entry(&mut entry, &line),
                    Ok(_) => put(&mut entry, "raw", json!(written)),
                    Err(reason) => {
                        put(&mut entry, "raw", json!(written));
                        put(&mut entry, "error", json!(reason));
                    }
                }
                sink(Value::Object(entry))
            })?;
        }
        Ok(json!({ "entries": count }))
    }
}

const SESSION_FIELDS: [&str; 26] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "name",
    "user_named",
    "summary",
    "summary_count",
    "cwd",
    "git_root",
    "branch",
    "created_at",
    "updated_at",
    "first_user_message",
    "origin",
    "archived",
    "events",
    "user_messages",
    "assistant_messages",
    "tool_calls",
    "commands_run",
    "first_time",
    "last_time",
    "models",
    "copilot_versions",
    "error",
];

/// The names and values at the top of a small YAML file: `name: value`,
/// a value in quotes taken out of them, and a value that runs on over
/// indented lines (`|` or `>`) joined a line to a line.
fn top_of_yaml(text: &str) -> BTreeMap<String, String> {
    let mut held = BTreeMap::new();
    let mut running: Option<String> = None;
    for line in text.lines() {
        let indented = line.starts_with([' ', '\t']);
        if let (Some(name), true) = (&running, indented || line.trim().is_empty()) {
            let value: &mut String = held.entry(name.clone()).or_default();
            if !value.is_empty() {
                value.push('\n');
            }
            value.push_str(line.trim());
            continue;
        }
        running = None;
        if indented {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || name.starts_with(['#', '-']) {
            continue;
        }
        if matches!(value, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
            running = Some(name.to_string());
            held.insert(name.to_string(), String::new());
            continue;
        }
        let quoted = value.len() >= 2
            && (value.starts_with('"') && value.ends_with('"')
                || value.starts_with('\'') && value.ends_with('\''));
        let value = if quoted {
            &value[1..value.len() - 1]
        } else {
            value
        };
        held.insert(name.to_string(), value.to_string());
    }
    held
}

/// What is gathered of one session from the files in its folder.
#[derive(Default)]
struct Session {
    from: Option<usize>,
    yaml: Option<BTreeMap<String, String>>,
    editor: Option<Value>,
    events: u64,
    asked: u64,
    answered: u64,
    calls: u64,
    commands: u64,
    first: Option<i64>,
    last: Option<i64>,
    models: Vec<String>,
    versions: Vec<String>,
    counted: bool,
    problem: Option<String>,
}

pub struct CopilotCliSessions;

impl Parser for CopilotCliSessions {
    fn artifact_id(&self) -> &'static str {
        "copilot_cli_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // A session's files are gathered by the folder they are in.
        let mut order: Vec<(String, String)> = Vec::new();
        let mut sessions: HashMap<(String, String), Session> = HashMap::new();
        for (index, source) in sources.iter().enumerate() {
            let Some(id) = session_of(&source.original_path) else {
                continue;
            };
            let root = under(&source.original_path, "session-state")
                .map(|(root, _)| root)
                .unwrap_or_default();
            let key = (root, id.to_lowercase());
            if !sessions.contains_key(&key) {
                order.push(key.clone());
            }
            let session = sessions.entry(key).or_default();
            let name = file_name(&source.original_path).to_ascii_lowercase();
            let note = |list: &mut Vec<String>, value: Option<&Value>| {
                if let Some(text) = value.and_then(Value::as_str) {
                    if !list.iter().any(|known| known == text) {
                        list.push(text.to_string());
                    }
                }
            };
            match name.as_str() {
                "workspace.yaml" => {
                    session.from = Some(index);
                    match crate::lnk::bytes_of(source) {
                        Ok(bytes) => session.yaml = Some(top_of_yaml(&log_text(&bytes))),
                        Err(e) => session.problem = Some(e.to_string()),
                    }
                }
                "vscode.metadata.json" => {
                    session.from.get_or_insert(index);
                    session.editor = crate::lnk::bytes_of(source)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
                }
                "events.jsonl" => {
                    session.from.get_or_insert(index);
                    session.counted = true;
                    each_line(source, &mut |_, read, _| {
                        // A line that cannot be read is not an event. It
                        // is an entry of `copilot_cli_events`, which says
                        // so.
                        let Ok(line) = read else {
                            return Ok(());
                        };
                        session.events += 1;
                        if let Some(time) = line.get("timestamp").and_then(time_of) {
                            session.first =
                                Some(session.first.map_or(time, |known| known.min(time)));
                            session.last = Some(session.last.map_or(time, |known| known.max(time)));
                        }
                        let data = line.get("data");
                        match line.get("type").and_then(Value::as_str) {
                            Some("user.message") => session.asked += 1,
                            Some("assistant.message") => session.answered += 1,
                            Some("tool.execution_start") => {
                                session.calls += 1;
                                let command = data
                                    .and_then(|data| data.get("arguments"))
                                    .and_then(|given| given.get("command"));
                                if command.is_some_and(Value::is_string) {
                                    session.commands += 1;
                                }
                            }
                            _ => {}
                        }
                        for name in ["model", "currentModel", "selectedModel"] {
                            note(&mut session.models, data.and_then(|data| data.get(name)));
                        }
                        note(
                            &mut session.versions,
                            data.and_then(|data| data.get("copilotVersion")),
                        );
                        Ok(())
                    })?;
                }
                _ => {}
            }
        }
        let mut entries = Vec::new();
        for key in order {
            let session = &sessions[&key];
            let Some(from) = session.from else {
                continue;
            };
            let mut entry = blank(&sources[from], &SESSION_FIELDS);
            put(
                &mut entry,
                "session_id",
                json!(session_of(&sources[from].original_path)),
            );
            if let Some(yaml) = &session.yaml {
                for name in ["name", "summary", "cwd", "git_root", "branch"] {
                    put(&mut entry, name, json!(yaml.get(name)));
                }
                put(
                    &mut entry,
                    "user_named",
                    json!(yaml
                        .get("user_named")
                        .and_then(|value| value.parse::<bool>().ok())),
                );
                put(
                    &mut entry,
                    "summary_count",
                    json!(yaml
                        .get("summary_count")
                        .and_then(|value| value.parse::<i64>().ok())),
                );
                for name in ["created_at", "updated_at"] {
                    put(
                        &mut entry,
                        name,
                        json!(yaml.get(name).and_then(|value| written_time(value))),
                    );
                }
            }
            if let Some(editor) = &session.editor {
                put(
                    &mut entry,
                    "first_user_message",
                    json!(editor.get("firstUserMessage")),
                );
                put(&mut entry, "origin", json!(editor.get("origin")));
                put(&mut entry, "archived", json!(editor.get("archived")));
            }
            if session.counted {
                put(&mut entry, "events", json!(session.events));
                put(&mut entry, "user_messages", json!(session.asked));
                put(&mut entry, "assistant_messages", json!(session.answered));
                put(&mut entry, "tool_calls", json!(session.calls));
                put(&mut entry, "commands_run", json!(session.commands));
                put(&mut entry, "first_time", json!(session.first));
                put(&mut entry, "last_time", json!(session.last));
                put(&mut entry, "models", json!(session.models));
                put(&mut entry, "copilot_versions", json!(session.versions));
            }
            put(&mut entry, "error", json!(session.problem));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const CHECKPOINT_FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "name",
    "number",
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

pub struct CopilotCliCheckpoints;

impl Parser for CopilotCliCheckpoints {
    fn artifact_id(&self) -> &'static str {
        "copilot_cli_checkpoints"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CHECKPOINT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &CHECKPOINT_FIELDS);
            let name = file_name(&source.original_path);
            put(
                &mut entry,
                "session_id",
                json!(session_of(&source.original_path)),
            );
            put(&mut entry, "name", json!(name));
            // `001-what-it-is-of.md` is the first.
            let digits = name.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && name[digits..].starts_with('-') {
                put(
                    &mut entry,
                    "number",
                    json!(name[..digits].parse::<i64>().ok()),
                );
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
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const TODO_FIELDS: [&str; 12] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "todo_id",
    "title",
    "description",
    "status",
    "created_written",
    "updated_written",
    "depends_on",
    "error",
];

fn todos(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let mut waits: HashMap<String, Vec<String>> = HashMap::new();
    if database.has_table("todo_deps") {
        database.rows("todo_deps", &mut |_, row| {
            if let (Some(todo), Some(on)) = (row.string("todo_id"), row.string("depends_on")) {
                waits.entry(todo).or_default().push(on);
            }
            Ok(())
        })?;
    }
    database.rows("todos", &mut |_, row| {
        let mut entry = blank();
        let id = row.string("id");
        let session = entry
            .get("source")
            .and_then(Value::as_str)
            .and_then(session_of);
        put(&mut entry, "session_id", json!(session));
        put(&mut entry, "title", json!(row.string("title")));
        put(&mut entry, "description", json!(row.string("description")));
        put(&mut entry, "status", json!(row.string("status")));
        put(
            &mut entry,
            "created_written",
            json!(row.string("created_at")),
        );
        put(
            &mut entry,
            "updated_written",
            json!(row.string("updated_at")),
        );
        put(
            &mut entry,
            "depends_on",
            json!(id.as_ref().and_then(|id| waits.get(id))),
        );
        put(&mut entry, "todo_id", json!(id));
        give(entry)
    })
}

pub static COPILOT_CLI_TODOS: AppDatabase = AppDatabase {
    id: "copilot_cli_todos",
    fields: &TODO_FIELDS,
    read: todos,
    streamed: false,
};

const STORE_FIELDS: [&str; 17] = [
    "source",
    "username",
    "user_sid",
    "record",
    "session_id",
    "cwd",
    "repository",
    "host_type",
    "branch",
    "summary",
    "created_at",
    "updated_at",
    "turn_index",
    "user_message",
    "assistant_response",
    "timestamp",
    "error",
];

fn store(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let time = |text: Option<String>| text.as_deref().and_then(|text| written_time(text.trim()));
    database.rows("sessions", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "record", json!("session"));
        put(&mut entry, "session_id", json!(row.string("id")));
        for column in ["cwd", "repository", "host_type", "branch", "summary"] {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(
            &mut entry,
            "created_at",
            json!(time(row.string("created_at"))),
        );
        put(
            &mut entry,
            "updated_at",
            json!(time(row.string("updated_at"))),
        );
        give(entry)
    })?;
    if database.has_table("turns") {
        database.rows("turns", &mut |_, row| {
            let mut entry = blank();
            put(&mut entry, "record", json!("turn"));
            put(&mut entry, "session_id", json!(row.string("session_id")));
            put(&mut entry, "turn_index", json!(row.integer("turn_index")));
            put(
                &mut entry,
                "user_message",
                json!(row.string("user_message")),
            );
            put(
                &mut entry,
                "assistant_response",
                json!(row.string("assistant_response")),
            );
            put(
                &mut entry,
                "timestamp",
                json!(time(row.string("timestamp"))),
            );
            give(entry)
        })?;
    }
    Ok(())
}

pub static COPILOT_CLI_STORE: AppDatabase = AppDatabase {
    id: "copilot_cli_store",
    fields: &STORE_FIELDS,
    read: store,
    streamed: false,
};

const LOG_FIELDS: [&str; 12] = [
    "source",
    "username",
    "user_sid",
    "log",
    "started_at",
    "pid",
    "line",
    "timestamp",
    "level",
    "component",
    "message",
    "text",
];

const LOG_FIELDS_WITH_ERROR: [&str; 13] = {
    let mut all = [""; 13];
    let mut at = 0;
    while at < 12 {
        all[at] = LOG_FIELDS[at];
        at += 1;
    }
    all[12] = "error";
    all
};

/// A word in square brackets at the start, and what follows it.
fn bracketed(rest: &str) -> Option<(&str, &str)> {
    let inner = rest.strip_prefix('[')?;
    let (word, after) = inner.split_once(']')?;
    (!word.is_empty() && word.len() <= 64)
        .then_some((word, after.strip_prefix(' ').unwrap_or(after)))
}

pub struct CopilotCliLogs;

impl Parser for CopilotCliLogs {
    fn artifact_id(&self) -> &'static str {
        "copilot_cli_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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
            // `process-<milliseconds>-<process id>.log`.
            let mut named = log
                .strip_prefix("process-")
                .and_then(|rest| rest.strip_suffix(".log"))
                .map(|rest| rest.split('-'))
                .into_iter()
                .flatten()
                .map(|part| part.parse::<i64>().ok());
            let started = named
                .next()
                .flatten()
                .filter(|at| crate::epoch::of(*at, crate::epoch::Unit::Millis).is_some());
            let pid = started.and_then(|_| named.next().flatten());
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
                put(&mut entry, "started_at", json!(started));
                put(&mut entry, "pid", json!(pid));
                put(&mut entry, "line", json!(index + 1));
                // `2024-03-01T10:20:30.250Z [LEVEL] [part] words`.
                if let Some((when, rest)) = line.split_once(' ') {
                    if let Some(time) = written_time(when) {
                        put(&mut entry, "timestamp", json!(time));
                        if let Some((level, after)) = bracketed(rest) {
                            put(&mut entry, "level", json!(level));
                            match bracketed(after) {
                                Some((component, words)) => {
                                    put(&mut entry, "component", json!(component));
                                    put(&mut entry, "message", json!(words));
                                }
                                None => put(&mut entry, "message", json!(after)),
                            }
                        }
                    }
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
    const AT: &str = "2024-03-01T10:20:30.250Z";
    const STATE: &str = "C:\\Users\\ada\\.copilot\\session-state\\sess-1";

    fn events() -> Vec<u8> {
        let mut out = Vec::new();
        for line in [
            json!({"id": "e1", "parentId": null, "timestamp": AT, "type": "session.start",
                   "data": {"sessionId": "sess-1", "copilotVersion": "1.2.3", "selectedModel": "made-up",
                            "context": {"cwd": "D:\\work", "gitRoot": "D:\\work", "branch": "main", "headCommit": "abc"}}}),
            json!({"id": "e2", "parentId": "e1", "timestamp": AT, "type": "user.message",
                   "data": {"content": "add a page", "transformedContent": "<x>add a page", "interactionId": "i1",
                            "attachments": []}}),
            json!({"id": "e3", "parentId": "e2", "timestamp": AT, "type": "assistant.message",
                   "data": {"content": "I will", "model": "made-up", "messageId": "m1", "outputTokens": 5,
                            "encryptedContent": "opaque", "toolRequests": [
                                {"name": "shell", "toolCallId": "c1", "type": "function", "arguments": {"command": "dir"}},
                                {"name": "create", "toolCallId": "c2", "type": "function", "arguments": {"path": "D:\\work\\page.txt"}}]}}),
            json!({"id": "e4", "parentId": "e3", "timestamp": AT, "type": "tool.execution_start",
                   "data": {"toolCallId": "c1", "toolName": "shell", "arguments": {"command": "dir"}}}),
            json!({"id": "e5", "parentId": "e4", "timestamp": "2024-03-01T10:20:31.250Z", "type": "tool.execution_complete",
                   "data": {"toolCallId": "c1", "success": false, "result": {"content": "short", "detailedContent": "long"},
                            "error": {"code": "denied", "message": "refused"}, "toolTelemetry": {}}}),
        ] {
            out.extend_from_slice(line.to_string().as_bytes());
            out.push(b'\n');
        }
        out.extend_from_slice(b"not json\n");
        out
    }

    #[test]
    fn an_event_gives_its_named_parts_and_the_names_of_the_rest() {
        let entries = CopilotCliEvents
            .parse(&[SourceFile::from_bytes(
                format!("{STATE}\\events.jsonl"),
                events(),
            )])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_events", &EVENT_FIELDS_WITH_ERROR, &entries);
        assert_eq!(entries.len(), 6);
        let began = &entries[0];
        assert_eq!(began["username"], "ada");
        assert_eq!(began["session_id"], "sess-1");
        assert_eq!(began["type"], "session.start");
        assert_eq!(began["timestamp"], WHEN);
        assert_eq!(began["model"], "made-up");
        assert_eq!(began["cwd"], "D:\\work");
        assert_eq!(began["branch"], "main");
        assert_eq!(began["head_commit"], "abc");
        assert_eq!(began["copilot_version"], "1.2.3");
        assert_eq!(began["other_fields"], json!(["sessionId"]));
        let asked = &entries[1];
        assert_eq!(asked["parent_id"], "e1");
        assert_eq!(asked["text"], "add a page");
        assert_eq!(asked["transformed_text"], "<x>add a page");
        assert_eq!(asked["other_fields"], json!(["attachments"]));
        let answered = &entries[2];
        assert_eq!(answered["output_tokens"], 5);
        assert_eq!(answered["tool_requests"][1]["name"], "create");
        assert_eq!(answered["commands"], json!(["dir"]));
        assert_eq!(answered["file_paths"], json!(["D:\\work\\page.txt"]));
        assert_eq!(answered["other_fields"], json!(["encryptedContent"]));
        assert!(!answered.to_string().contains("opaque"));
        assert_eq!(entries[3]["tool_name"], "shell");
        assert_eq!(entries[3]["commands"], json!(["dir"]));
        let ended = &entries[4];
        assert_eq!(ended["success"], false);
        assert_eq!(ended["result_text"], "short");
        assert_eq!(ended["result_detail"], "long");
        assert_eq!(ended["error_code"], "denied");
        assert_eq!(ended["error_message"], "refused");
        assert_eq!(entries[5]["raw"], "not json");
    }

    #[test]
    fn a_session_is_gathered_from_the_files_in_its_folder() {
        let entries = CopilotCliSessions
            .parse(&[
                SourceFile::from_bytes(format!("{STATE}\\events.jsonl"), events()),
                SourceFile::from_bytes(
                    format!("{STATE}\\workspace.yaml"),
                    b"id: sess-1\ncwd: \"D:\\work\"\nname: A page\nuser_named: false\nsummary_count: 2\ncreated_at: 2024-03-01T10:20:30.250Z\nsummary: |\n  first line\n  second line\nbranch: main\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{STATE}\\vscode.metadata.json"),
                    br#"{"firstUserMessage":"add a page","origin":"vscode","archived":false}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.copilot\\session-state\\sess-2\\workspace.yaml",
                    b"id: sess-2\nname: 'Other'\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_sessions", &SESSION_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let one = &entries[0];
        assert_eq!(one["session_id"], "sess-1");
        assert!(one["source"].as_str().unwrap().ends_with("workspace.yaml"));
        assert_eq!(one["name"], "A page");
        assert_eq!(one["cwd"], "D:\\work");
        assert_eq!(one["user_named"], false);
        assert_eq!(one["summary_count"], 2);
        assert_eq!(one["summary"], "first line\nsecond line");
        assert_eq!(one["branch"], "main");
        assert_eq!(one["created_at"], WHEN);
        assert_eq!(one["first_user_message"], "add a page");
        assert_eq!(one["origin"], "vscode");
        assert_eq!(one["events"], 5);
        assert_eq!(one["user_messages"], 1);
        assert_eq!(one["assistant_messages"], 1);
        assert_eq!(one["tool_calls"], 1);
        assert_eq!(one["commands_run"], 1);
        assert_eq!(one["first_time"], WHEN);
        assert_eq!(one["last_time"], WHEN + 1000);
        assert_eq!(one["models"], json!(["made-up"]));
        assert_eq!(one["copilot_versions"], json!(["1.2.3"]));
        assert_eq!(entries[1]["name"], "Other");
        assert_eq!(entries[1]["events"], Value::Null);
    }

    #[test]
    fn checkpoints_todos_the_store_and_logs_are_read() {
        let notes = CopilotCliCheckpoints
            .parse(&[
                SourceFile::from_bytes(
                    format!("{STATE}\\checkpoints\\002-a-page.md"),
                    b"# A page\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{STATE}\\checkpoints\\index.md"),
                    b"- 002\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_checkpoints", &CHECKPOINT_FIELDS, &notes);
        assert_eq!(notes[0]["session_id"], "sess-1");
        assert_eq!(notes[0]["number"], 2);
        assert_eq!(notes[0]["text"], "# A page\n");
        assert_eq!(notes[1]["name"], "index.md");
        assert_eq!(notes[1]["number"], Value::Null);

        let text = |value: &str| V::Text(value.to_string());
        let raw = database(&[
            (
                "todos",
                "CREATE TABLE todos (id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT, status TEXT, \
                 created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)",
                vec![(
                    1,
                    vec![text("t-1"), text("Add a page"), V::Null, text("done"), text("2024-03-01 10:20:30"), V::Null],
                )],
            ),
            (
                "todo_deps",
                "CREATE TABLE todo_deps (todo_id TEXT, depends_on TEXT, PRIMARY KEY (todo_id, depends_on))",
                vec![(1, vec![text("t-1"), text("t-0")])],
            ),
        ]);
        let tasks = COPILOT_CLI_TODOS
            .parse(&[SourceFile::from_bytes(format!("{STATE}\\session.db"), raw)])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_todos", COPILOT_CLI_TODOS.fields, &tasks);
        assert_eq!(tasks[0]["session_id"], "sess-1");
        assert_eq!(tasks[0]["todo_id"], "t-1");
        assert_eq!(tasks[0]["title"], "Add a page");
        assert_eq!(tasks[0]["status"], "done");
        assert_eq!(tasks[0]["created_written"], "2024-03-01 10:20:30");
        assert_eq!(tasks[0]["depends_on"], json!(["t-0"]));

        let raw = database(&[
            (
                "sessions",
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, cwd TEXT, repository TEXT, host_type TEXT, branch TEXT, \
                 summary TEXT, created_at TEXT, updated_at TEXT)",
                vec![(1, vec![text("sess-1"), text("D:\\work"), V::Null, V::Null, V::Null, text("A page"), text(AT), text(AT)])],
            ),
            (
                "turns",
                "CREATE TABLE turns (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, turn_index INTEGER, \
                 user_message TEXT, assistant_response TEXT, timestamp TEXT)",
                vec![(1, vec![V::Null, text("sess-1"), V::Integer(0), text("add a page"), V::Null, text(AT)])],
            ),
        ]);
        let stored = COPILOT_CLI_STORE
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.copilot\\session-store.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_store", COPILOT_CLI_STORE.fields, &stored);
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0]["record"], "session");
        assert_eq!(stored[0]["summary"], "A page");
        assert_eq!(stored[0]["created_at"], WHEN);
        assert_eq!(stored[1]["record"], "turn");
        assert_eq!(stored[1]["turn_index"], 0);
        assert_eq!(stored[1]["user_message"], "add a page");
        assert_eq!(stored[1]["timestamp"], WHEN);

        let logs = CopilotCliLogs
            .parse(&[SourceFile::from_bytes(
                format!("C:\\Users\\ada\\.copilot\\logs\\process-{WHEN}-4242.log"),
                format!("{AT} [INFO] [core:start] began [here]\n{AT} [WARNING] slow\nmore of it\n")
                    .into_bytes(),
            )])
            .unwrap();
        crate::assert_declared_fields("copilot_cli_logs", &LOG_FIELDS_WITH_ERROR, &logs);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0]["started_at"], WHEN);
        assert_eq!(logs[0]["pid"], 4242);
        assert_eq!(logs[0]["timestamp"], WHEN);
        assert_eq!(logs[0]["level"], "INFO");
        assert_eq!(logs[0]["component"], "core:start");
        assert_eq!(logs[0]["message"], "began [here]");
        assert_eq!(logs[1]["level"], "WARNING");
        assert_eq!(logs[1]["component"], Value::Null);
        assert_eq!(logs[1]["message"], "slow");
        assert_eq!(logs[2]["timestamp"], Value::Null);
        assert_eq!(logs[2]["text"], "more of it");
    }
}
