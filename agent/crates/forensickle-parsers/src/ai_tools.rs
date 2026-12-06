//! What AI coding tools keep of their own use: Claude Code and Codex.
//!
//! Both run in a terminal or inside an editor, take a request in words,
//! and act on it: they read files, change them and run commands. Each
//! writes a transcript of every session as a file of JSON lines in the
//! user's profile, one line to a record, and that transcript holds what
//! was asked, what was answered, every command run and every file
//! changed. No other tool reads these as artifacts, so there is nothing
//! to compare with but the files themselves, and the tools change what
//! they write from version to version. This family is experimental: a
//! line of a kind not known here is still reported, as it is stored.
//!
//! Every entry begins with `source`, `username` and `user_sid`, and ends
//! with `error`, why a file or a line could not be read. Times are UTC
//! epoch milliseconds.
//!
//! `claude_code_messages`: one entry for each line of each transcript
//! under `.claude\projects`.
//!   project_folder      the folder the transcript is in, which Claude
//!                       Code names after the folder it was run in
//!   line                the line's number in the file, from 1
//!   record, subtype     what kind of line it is, as stored: `user`,
//!                       `assistant`, `system`, and kinds the program
//!                       keeps for itself
//!   timestamp, session_id, uuid, parent_uuid
//!   is_sidechain, agent_id
//!                       set on what a helper started by the session did
//!   cwd, git_branch     the folder and branch the session was in
//!   version, entrypoint the program's version, and how it was started:
//!                       `cli` in a terminal, `claude-vscode` in VS Code
//!   role, model
//!   text                the words of the message
//!   thinking            the model's reasoning, where it is kept
//!   tool_calls          each thing the model did: `id`, `name` and the
//!                       `input` it gave
//!   commands            the commands among those, by themselves
//!   file_paths          the files among those, by themselves
//!   tool_results        what came back from each: `tool_use_id`,
//!                       `is_error` and `text`
//!   stop_reason, request_id
//!   input_tokens, output_tokens, cache_read_tokens,
//!   cache_creation_tokens
//!   permission_source   who allowed an action: a rule (`config`) or the
//!                       user
//!   permission_mode
//!   title, last_prompt, pr_url
//!                       from the lines that hold a session's title, its
//!                       last request and a pull request it opened
//!   raw                 the line as stored, for a kind other than `user`,
//!                       `assistant` and `system`
//!
//! `claude_code_sessions`: one entry for each transcript.
//!   project_folder, session_id
//!   cwds, git_branches, versions, entrypoints, models
//!   first_time, last_time
//!   lines, user_prompts, assistant_messages, tool_calls
//!   commands_run, files_named
//!   title, last_prompt, pr_urls
//!   total_cost_usd      as the program last recorded it
//!   records             how many lines there are of each kind
//!
//! `claude_code_history`: each request typed, from `.claude\history.jsonl`.
//!   line, timestamp, project, session_id
//!   display             the request as typed
//!   pasted              what was pasted into it: `id`, `type`, `content`
//!                       and `content_hash`
//!
//! `codex_events`: one entry for each line of each session file under
//! `.codex\sessions`.
//!   line, timestamp
//!   record, kind        what the line is, as stored: `response_item`
//!                       with `message` or `function_call`, `event_msg`
//!                       with `exec_command_end`, and so on
//!   session_id          from the line that begins the file
//!   session_file_id     the file's name, which holds when the session
//!                       began and its ID
//!   turn_id, call_id
//!   role, text          a message's
//!   name, arguments, output
//!                       a tool called, what it was given and what came
//!                       back
//!   command, cwd, exit_code, status, stdout, stderr, duration_ms
//!                       a command run
//!   changes             the files a patch changed: `path`, `type` and
//!                       `unified_diff`
//!   success             whether a patch applied
//!   model, cli_version, originator, session_source
//!                       `originator` says how Codex was started:
//!                       `codex-tui` in a terminal, `codex_vscode` in VS
//!                       Code
//!   git_branch, git_commit, git_repository
//!   approval_policy
//!   thread_name
//!   encrypted           true where the line's content is stored
//!                       encrypted, as the model's reasoning is
//!   raw                 the line as stored, for a kind not known here
//!
//! `codex_sessions`: one entry for each session file.
//!   session_id, session_file_id, cwds, cli_versions, originators,
//!   models
//!   git_branch, git_commit, git_repository
//!   first_time, last_time
//!   lines, user_messages, agent_messages, tool_calls
//!   commands_run, commands_failed, patches_applied
//!   thread_name
//!   records             how many lines there are of each kind
//!
//! `codex_history`: each request typed, from `.codex\history.jsonl`.
//!   line, timestamp, session_id, text
//!
//! `ai_tool_credentials`: the files these tools keep their sign-in in. A
//! file's presence, size, times and SHA-256 are reported. What is in it
//! is not, and the file is not kept.
//!   tool                `claude_code` or `codex`
//!   size, created, modified, accessed, changed, sha256

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

type Entry = Map<String, Value>;
type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;
/// What is done with a line: its number, what it holds or why it could
/// not be read, and the line as stored.
type EachLine<'a> = dyn FnMut(u64, Result<Value, String>, &str) -> Result<(), ParseError> + 'a;

fn put(entry: &mut Entry, field: &str, value: Value) {
    entry.insert(field.to_string(), value);
}

fn blank(source: &SourceFile, fields: &[&str]) -> Entry {
    let mut entry = Map::new();
    for field in fields {
        let value = match *field {
            "source" => json!(source.original_path),
            "username" => json!(username_from_path(&source.original_path)),
            "user_sid" => json!(source.user_sid),
            _ => Value::Null,
        };
        entry.insert(field.to_string(), value);
    }
    entry
}

/// A time written `2024-03-01T10:20:30.123Z`, as UTC epoch milliseconds.
/// One with an offset from UTC is moved by it.
fn written_time(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 || !text.is_ascii() {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let marks = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if marks.iter().any(|(at, c)| bytes[*at] != *c) || !matches!(bytes[10], b'T' | b' ') {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let mut rest = &text[19..];
    let mut millis = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        let mut first: String = fraction[..digits].chars().take(3).collect();
        while first.len() < 3 {
            first.push('0');
        }
        millis = first.parse::<i64>().ok()?;
        rest = &fraction[digits..];
    }
    let offset_minutes = match rest {
        "" | "Z" | "z" => 0,
        zone => {
            let sign = match zone.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let digits: String = zone[1..].chars().filter(char::is_ascii_digit).collect();
            if digits.len() != 4 {
                return None;
            }
            sign * (digits[..2].parse::<i64>().ok()? * 60 + digits[2..].parse::<i64>().ok()?)
        }
    };
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1000 + millis)
}

/// A time a line holds as text or as a count. A count too small to be of
/// milliseconds in this century is one of seconds.
fn time_of(value: &Value) -> Option<i64> {
    match value {
        Value::String(text) => written_time(text),
        Value::Number(number) => {
            let count = number.as_i64().filter(|count| *count > 0)?;
            Some(if count < 100_000_000_000 {
                count * 1000
            } else {
                count
            })
        }
        _ => None,
    }
}

fn text_of(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string)
}

/// Gives each line of a file of JSON lines to `each`, with its number
/// from 1: the line read as JSON, or why it could not be. Empty lines are
/// passed over. What `each` returns as an error ends the reading.
fn each_line(source: &SourceFile, each: &mut EachLine<'_>) -> Result<(), ParseError> {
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
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let read = serde_json::from_str::<Value>(line).map_err(|e| format!("not JSON: {e}"));
        each(number, read, line)?;
    }
}

/// The folder under `projects` that a transcript is in or under.
fn project_folder(path: &str) -> Option<&str> {
    let mut parts = path.split(['\\', '/']);
    parts.find(|part| part.eq_ignore_ascii_case("projects"))?;
    let folder = parts.next()?;
    // The file itself, where it is straight under `projects`.
    parts.next().map(|_| folder)
}

fn file_stem(path: &str) -> Option<&str> {
    let name = path.rsplit(['\\', '/']).next()?;
    Some(name.rsplit_once('.').map_or(name, |(stem, _)| stem))
}

/// Adds a value to a list of the distinct ones seen, in the order seen.
fn note(seen: &mut Vec<String>, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        if !seen.iter().any(|known| known == value) {
            seen.push(value.to_string());
        }
    }
}

const CLAUDE_MESSAGE_FIELDS: [&str; 37] = [
    "source",
    "username",
    "user_sid",
    "project_folder",
    "line",
    "record",
    "subtype",
    "timestamp",
    "session_id",
    "uuid",
    "parent_uuid",
    "is_sidechain",
    "agent_id",
    "cwd",
    "git_branch",
    "version",
    "entrypoint",
    "role",
    "model",
    "text",
    "thinking",
    "tool_calls",
    "commands",
    "file_paths",
    "tool_results",
    "stop_reason",
    "request_id",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_creation_tokens",
    "permission_source",
    "permission_mode",
    "title",
    "last_prompt",
    "pr_url",
    "raw",
];

/// What a line of a Claude Code transcript says, picked out of it.
#[derive(Default)]
struct ClaudeLine {
    record: Option<String>,
    role: Option<String>,
    model: Option<String>,
    text: Option<String>,
    thinking: Option<String>,
    tool_calls: Vec<Value>,
    commands: Vec<String>,
    file_paths: Vec<String>,
    tool_results: Vec<Value>,
}

/// The text of a tool's result: text as it is, or the text parts of a
/// list joined.
fn result_text(content: &Value) -> Option<String> {
    match content {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) => {
            let texts: Vec<&str> = parts
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
}

fn claude_line(line: &Value) -> ClaudeLine {
    let mut found = ClaudeLine {
        record: line.get("type").and_then(text_of),
        ..Default::default()
    };
    let Some(message) = line.get("message") else {
        return found;
    };
    found.role = message.get("role").and_then(text_of);
    found.model = message.get("model").and_then(text_of);
    let (mut texts, mut thoughts) = (Vec::new(), Vec::new());
    match message.get("content") {
        Some(Value::String(text)) => texts.push(text.clone()),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => texts.extend(block.get("text").and_then(text_of)),
                    Some("thinking") => thoughts.extend(block.get("thinking").and_then(text_of)),
                    Some("tool_use") => {
                        let input = block.get("input").cloned().unwrap_or(Value::Null);
                        if let Some(command) = input.get("command").and_then(Value::as_str) {
                            found.commands.push(command.to_string());
                        }
                        for name in ["file_path", "path", "notebook_path"] {
                            if let Some(path) = input.get(name).and_then(Value::as_str) {
                                found.file_paths.push(path.to_string());
                            }
                        }
                        found.tool_calls.push(json!({
                            "id": block.get("id"),
                            "name": block.get("name"),
                            "input": input,
                        }));
                    }
                    Some("tool_result") => found.tool_results.push(json!({
                        "tool_use_id": block.get("tool_use_id"),
                        "is_error": block.get("is_error").and_then(Value::as_bool),
                        "text": block.get("content").and_then(result_text),
                    })),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    found.text = (!texts.is_empty()).then(|| texts.join("\n"));
    found.thinking = (!thoughts.is_empty()).then(|| thoughts.join("\n"));
    found
}

pub struct ClaudeCodeMessages;

/// Those fields and `error`, which every entry ends with.
const CLAUDE_MESSAGE_ALL: [&str; 38] = {
    let mut all = [""; 38];
    let mut at = 0;
    while at < 37 {
        all[at] = CLAUDE_MESSAGE_FIELDS[at];
        at += 1;
    }
    all[37] = "error";
    all
};

impl Parser for ClaudeCodeMessages {
    fn artifact_id(&self) -> &'static str {
        "claude_code_messages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CLAUDE_MESSAGE_ALL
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
        let fields = CLAUDE_MESSAGE_ALL;
        let mut count = 0u64;
        for source in sources {
            let folder = project_folder(&source.original_path).map(str::to_string);
            each_line(source, &mut |number, read, stored| {
                let mut entry = blank(source, &fields);
                put(&mut entry, "project_folder", json!(folder));
                put(&mut entry, "line", json!(number));
                count += 1;
                let line = match read {
                    Ok(line) => line,
                    Err(reason) => {
                        put(&mut entry, "raw", json!(stored));
                        put(&mut entry, "error", json!(reason));
                        return sink(Value::Object(entry));
                    }
                };
                let found = claude_line(&line);
                let of = |name: &str| line.get(name).and_then(text_of);
                let conversation = matches!(
                    found.record.as_deref(),
                    Some("user" | "assistant" | "system")
                );
                put(&mut entry, "record", json!(found.record));
                put(&mut entry, "subtype", json!(of("subtype")));
                put(
                    &mut entry,
                    "timestamp",
                    json!(line.get("timestamp").and_then(time_of)),
                );
                put(&mut entry, "session_id", json!(of("sessionId")));
                put(&mut entry, "uuid", json!(of("uuid")));
                put(&mut entry, "parent_uuid", json!(of("parentUuid")));
                put(
                    &mut entry,
                    "is_sidechain",
                    json!(line.get("isSidechain").and_then(Value::as_bool)),
                );
                put(&mut entry, "agent_id", json!(of("agentId")));
                put(&mut entry, "cwd", json!(of("cwd")));
                put(&mut entry, "git_branch", json!(of("gitBranch")));
                put(&mut entry, "version", json!(of("version")));
                put(&mut entry, "entrypoint", json!(of("entrypoint")));
                put(&mut entry, "role", json!(found.role));
                put(&mut entry, "model", json!(found.model));
                // A system line keeps its words beside the message.
                put(
                    &mut entry,
                    "text",
                    json!(found.text.or_else(|| of("content"))),
                );
                put(&mut entry, "thinking", json!(found.thinking));
                put(&mut entry, "tool_calls", json!(found.tool_calls));
                put(&mut entry, "commands", json!(found.commands));
                put(&mut entry, "file_paths", json!(found.file_paths));
                put(&mut entry, "tool_results", json!(found.tool_results));
                let message = line.get("message");
                put(
                    &mut entry,
                    "stop_reason",
                    json!(message.and_then(|m| m.get("stop_reason")).and_then(text_of)),
                );
                put(&mut entry, "request_id", json!(of("requestId")));
                let usage = message.and_then(|m| m.get("usage"));
                for (field, name) in [
                    ("input_tokens", "input_tokens"),
                    ("output_tokens", "output_tokens"),
                    ("cache_read_tokens", "cache_read_input_tokens"),
                    ("cache_creation_tokens", "cache_creation_input_tokens"),
                ] {
                    put(
                        &mut entry,
                        field,
                        json!(usage.and_then(|u| u.get(name)).and_then(Value::as_i64)),
                    );
                }
                put(
                    &mut entry,
                    "permission_source",
                    json!(line
                        .get("permissionDecision")
                        .and_then(|d| d.get("source"))
                        .and_then(text_of)),
                );
                put(&mut entry, "permission_mode", json!(of("permissionMode")));
                put(&mut entry, "title", json!(of("aiTitle")));
                put(&mut entry, "last_prompt", json!(of("lastPrompt")));
                put(&mut entry, "pr_url", json!(of("prUrl")));
                if !conversation {
                    put(&mut entry, "raw", json!(stored));
                }
                sink(Value::Object(entry))
            })?;
        }
        Ok(json!({ "entries": count }))
    }
}

pub struct ClaudeCodeSessions;

const CLAUDE_SESSION_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "project_folder",
    "session_id",
    "cwds",
    "git_branches",
    "versions",
    "entrypoints",
    "models",
    "first_time",
    "last_time",
    "lines",
    "user_prompts",
    "assistant_messages",
    "tool_calls",
    "commands_run",
    "files_named",
    "title",
    "last_prompt",
    "pr_urls",
    "total_cost_usd",
    "records",
    "error",
];

impl Parser for ClaudeCodeSessions {
    fn artifact_id(&self) -> &'static str {
        "claude_code_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CLAUDE_SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let (mut cwds, mut branches, mut versions) = (Vec::new(), Vec::new(), Vec::new());
            let (mut entrypoints, mut models, mut prs) = (Vec::new(), Vec::new(), Vec::new());
            let mut files: Vec<String> = Vec::new();
            let mut records: BTreeMap<String, u64> = BTreeMap::new();
            let (mut first, mut last) = (None::<i64>, None::<i64>);
            let (mut lines, mut prompts, mut replies, mut calls, mut commands) =
                (0u64, 0u64, 0u64, 0u64, 0u64);
            let (mut title, mut last_prompt, mut cost) = (None, None, None);
            let mut unread = 0u64;
            each_line(source, &mut |_, read, _| {
                lines += 1;
                let Ok(line) = read else {
                    unread += 1;
                    return Ok(());
                };
                let of = |name: &str| line.get(name).and_then(Value::as_str);
                let found = claude_line(&line);
                *records
                    .entry(found.record.clone().unwrap_or_else(|| "(none)".into()))
                    .or_default() += 1;
                note(&mut cwds, of("cwd"));
                note(&mut branches, of("gitBranch"));
                note(&mut versions, of("version"));
                note(&mut entrypoints, of("entrypoint"));
                note(&mut models, found.model.as_deref());
                note(&mut prs, of("prUrl"));
                if let Some(time) = line.get("timestamp").and_then(time_of) {
                    first = Some(first.map_or(time, |known| known.min(time)));
                    last = Some(last.map_or(time, |known| known.max(time)));
                }
                match found.record.as_deref() {
                    // A line of the user's that only carries a tool's
                    // result back is not something the user asked.
                    Some("user") if found.text.is_some() && found.tool_results.is_empty() => {
                        prompts += 1;
                    }
                    Some("assistant") => replies += 1,
                    _ => {}
                }
                calls += found.tool_calls.len() as u64;
                commands += found.commands.len() as u64;
                for path in &found.file_paths {
                    note(&mut files, Some(path));
                }
                if let Some(named) = of("aiTitle") {
                    title = Some(named.to_string());
                }
                if let Some(asked) = of("lastPrompt") {
                    last_prompt = Some(asked.to_string());
                }
                if let Some(total) = line.get("totalCostUSD").and_then(Value::as_f64) {
                    cost = Some(total);
                }
                Ok(())
            })?;
            let mut entry = blank(source, &CLAUDE_SESSION_FIELDS);
            put(
                &mut entry,
                "project_folder",
                json!(project_folder(&source.original_path)),
            );
            put(
                &mut entry,
                "session_id",
                json!(file_stem(&source.original_path)),
            );
            put(&mut entry, "cwds", json!(cwds));
            put(&mut entry, "git_branches", json!(branches));
            put(&mut entry, "versions", json!(versions));
            put(&mut entry, "entrypoints", json!(entrypoints));
            put(&mut entry, "models", json!(models));
            put(&mut entry, "first_time", json!(first));
            put(&mut entry, "last_time", json!(last));
            put(&mut entry, "lines", json!(lines));
            put(&mut entry, "user_prompts", json!(prompts));
            put(&mut entry, "assistant_messages", json!(replies));
            put(&mut entry, "tool_calls", json!(calls));
            put(&mut entry, "commands_run", json!(commands));
            put(&mut entry, "files_named", json!(files.len()));
            put(&mut entry, "title", json!(title));
            put(&mut entry, "last_prompt", json!(last_prompt));
            put(&mut entry, "pr_urls", json!(prs));
            put(&mut entry, "total_cost_usd", json!(cost));
            put(&mut entry, "records", json!(records));
            if unread > 0 {
                put(
                    &mut entry,
                    "error",
                    json!(format!("{unread} of its lines are not JSON")),
                );
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

pub struct ClaudeCodeHistory;

const CLAUDE_HISTORY_FIELDS: [&str; 10] = [
    "source",
    "username",
    "user_sid",
    "line",
    "timestamp",
    "project",
    "session_id",
    "display",
    "pasted",
    "error",
];

impl Parser for ClaudeCodeHistory {
    fn artifact_id(&self) -> &'static str {
        "claude_code_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CLAUDE_HISTORY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            each_line(source, &mut |number, read, _| {
                let mut entry = blank(source, &CLAUDE_HISTORY_FIELDS);
                put(&mut entry, "line", json!(number));
                match read {
                    Err(reason) => put(&mut entry, "error", json!(reason)),
                    Ok(line) => {
                        put(
                            &mut entry,
                            "timestamp",
                            json!(line.get("timestamp").and_then(time_of)),
                        );
                        put(
                            &mut entry,
                            "project",
                            json!(line.get("project").and_then(text_of)),
                        );
                        put(
                            &mut entry,
                            "session_id",
                            json!(line.get("sessionId").and_then(text_of)),
                        );
                        put(
                            &mut entry,
                            "display",
                            json!(line.get("display").and_then(text_of)),
                        );
                        let pasted: Vec<Value> = line
                            .get("pastedContents")
                            .and_then(Value::as_object)
                            .into_iter()
                            .flatten()
                            .map(|(_, paste)| {
                                json!({
                                    "id": paste.get("id"),
                                    "type": paste.get("type"),
                                    "content": paste.get("content"),
                                    "content_hash": paste.get("contentHash"),
                                })
                            })
                            .collect();
                        put(&mut entry, "pasted", json!(pasted));
                    }
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

const CODEX_EVENT_FIELDS: [&str; 37] = [
    "source",
    "username",
    "user_sid",
    "line",
    "timestamp",
    "record",
    "kind",
    "session_id",
    "turn_id",
    "call_id",
    "role",
    "text",
    "name",
    "arguments",
    "output",
    "command",
    "cwd",
    "exit_code",
    "status",
    "stdout",
    "stderr",
    "duration_ms",
    "changes",
    "success",
    "model",
    "cli_version",
    "originator",
    "session_source",
    "git_branch",
    "git_commit",
    "git_repository",
    "approval_policy",
    "thread_name",
    "encrypted",
    "session_file_id",
    "raw",
    "error",
];

/// The kinds of line whose content is picked out here. Any other is given
/// as it is stored.
fn codex_known(record: &str, kind: Option<&str>) -> bool {
    match record {
        "session_meta" | "turn_context" => true,
        "response_item" => matches!(
            kind,
            Some(
                "message"
                    | "function_call"
                    | "function_call_output"
                    | "custom_tool_call"
                    | "custom_tool_call_output"
                    | "reasoning"
            )
        ),
        "event_msg" => matches!(
            kind,
            Some(
                "user_message"
                    | "agent_message"
                    | "exec_command_end"
                    | "patch_apply_end"
                    | "task_started"
                    | "task_complete"
                    | "thread_name_updated"
            )
        ),
        _ => false,
    }
}

/// The words of a Codex line: a message's text parts joined, or the text
/// an event carries.
fn codex_text(payload: &Value) -> Option<String> {
    if let Some(parts) = payload.get("content").and_then(Value::as_array) {
        let texts: Vec<&str> = parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect();
        if !texts.is_empty() {
            return Some(texts.join("\n"));
        }
    }
    ["message", "last_agent_message", "input"]
        .iter()
        .find_map(|name| payload.get(name).and_then(text_of))
}

/// How long a command took: as milliseconds outright, or from seconds and
/// billionths of one.
fn codex_duration(payload: &Value) -> Option<i64> {
    if let Some(ms) = payload.get("duration_ms").and_then(Value::as_i64) {
        return Some(ms);
    }
    let duration = payload.get("duration")?;
    let seconds = duration.get("secs").and_then(Value::as_i64)?;
    let nanos = duration.get("nanos").and_then(Value::as_i64).unwrap_or(0);
    Some(seconds * 1000 + nanos / 1_000_000)
}

/// The files a patch changed, each with the path it is stored under.
fn codex_changes(payload: &Value) -> Vec<Value> {
    payload
        .get("changes")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(path, change)| {
            json!({
                "path": path,
                "type": change.get("type"),
                "move_path": change.get("move_path"),
                "unified_diff": change.get("unified_diff"),
                "content": change.get("content"),
            })
        })
        .collect()
}

pub struct CodexEvents;

impl Parser for CodexEvents {
    fn artifact_id(&self) -> &'static str {
        "codex_events"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CODEX_EVENT_FIELDS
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
            // The line that begins a file says which session it is of.
            let mut session: Option<String> = None;
            let file = file_stem(&source.original_path).map(str::to_string);
            each_line(source, &mut |number, read, stored| {
                let mut entry = blank(source, &CODEX_EVENT_FIELDS);
                put(&mut entry, "line", json!(number));
                put(&mut entry, "session_file_id", json!(file));
                count += 1;
                let line = match read {
                    Ok(line) => line,
                    Err(reason) => {
                        put(&mut entry, "session_id", json!(session));
                        put(&mut entry, "raw", json!(stored));
                        put(&mut entry, "error", json!(reason));
                        return sink(Value::Object(entry));
                    }
                };
                let record = line.get("type").and_then(text_of);
                let nothing = Value::Null;
                let payload = line.get("payload").unwrap_or(&nothing);
                let kind = payload.get("type").and_then(text_of);
                let of = |name: &str| payload.get(name).and_then(text_of);
                if record.as_deref() == Some("session_meta") {
                    session = of("id").or(session.take());
                }
                put(
                    &mut entry,
                    "timestamp",
                    json!(line.get("timestamp").and_then(time_of)),
                );
                put(&mut entry, "session_id", json!(session));
                put(&mut entry, "turn_id", json!(of("turn_id")));
                put(&mut entry, "call_id", json!(of("call_id")));
                put(&mut entry, "role", json!(of("role")));
                put(&mut entry, "text", json!(codex_text(payload)));
                put(&mut entry, "name", json!(of("name")));
                put(&mut entry, "arguments", json!(of("arguments")));
                put(&mut entry, "output", json!(of("output")));
                put(
                    &mut entry,
                    "command",
                    payload
                        .get("command")
                        .filter(|command| command.is_array())
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                put(&mut entry, "cwd", json!(of("cwd")));
                put(
                    &mut entry,
                    "exit_code",
                    json!(payload.get("exit_code").and_then(Value::as_i64)),
                );
                put(&mut entry, "status", json!(of("status")));
                put(&mut entry, "stdout", json!(of("stdout")));
                put(&mut entry, "stderr", json!(of("stderr")));
                put(&mut entry, "duration_ms", json!(codex_duration(payload)));
                put(&mut entry, "changes", json!(codex_changes(payload)));
                put(
                    &mut entry,
                    "success",
                    json!(payload.get("success").and_then(Value::as_bool)),
                );
                put(&mut entry, "model", json!(of("model")));
                put(&mut entry, "cli_version", json!(of("cli_version")));
                put(&mut entry, "originator", json!(of("originator")));
                put(&mut entry, "session_source", json!(of("source")));
                let git = payload.get("git");
                let of_git = |name: &str| git.and_then(|git| git.get(name)).and_then(text_of);
                put(&mut entry, "git_branch", json!(of_git("branch")));
                put(&mut entry, "git_commit", json!(of_git("commit_hash")));
                put(
                    &mut entry,
                    "git_repository",
                    json!(of_git("repository_url")),
                );
                put(&mut entry, "approval_policy", json!(of("approval_policy")));
                put(&mut entry, "thread_name", json!(of("thread_name")));
                put(
                    &mut entry,
                    "encrypted",
                    json!(payload
                        .get("encrypted_content")
                        .and_then(Value::as_str)
                        .is_some_and(|content| !content.is_empty())),
                );
                if !codex_known(record.as_deref().unwrap_or(""), kind.as_deref()) {
                    put(&mut entry, "raw", json!(stored));
                }
                put(&mut entry, "record", json!(record));
                put(&mut entry, "kind", json!(kind));
                sink(Value::Object(entry))
            })?;
        }
        Ok(json!({ "entries": count }))
    }
}

pub struct CodexSessions;

const CODEX_SESSION_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "cwds",
    "cli_versions",
    "originators",
    "models",
    "git_branch",
    "git_commit",
    "git_repository",
    "first_time",
    "last_time",
    "lines",
    "user_messages",
    "agent_messages",
    "tool_calls",
    "commands_run",
    "commands_failed",
    "patches_applied",
    "thread_name",
    "records",
    "session_file_id",
    "error",
];

impl Parser for CodexSessions {
    fn artifact_id(&self) -> &'static str {
        "codex_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CODEX_SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let (mut cwds, mut versions, mut originators, mut models) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let mut records: BTreeMap<String, u64> = BTreeMap::new();
            let (mut first, mut last) = (None::<i64>, None::<i64>);
            let (mut lines, mut asked, mut answered, mut calls) = (0u64, 0u64, 0u64, 0u64);
            let (mut commands, mut failed, mut patches, mut unread) = (0u64, 0u64, 0u64, 0u64);
            let (mut session, mut thread) = (None, None);
            let (mut branch, mut commit, mut repository) = (None, None, None);
            each_line(source, &mut |_, read, _| {
                lines += 1;
                let Ok(line) = read else {
                    unread += 1;
                    return Ok(());
                };
                let record = line.get("type").and_then(Value::as_str).unwrap_or("(none)");
                let nothing = Value::Null;
                let payload = line.get("payload").unwrap_or(&nothing);
                let kind = payload.get("type").and_then(Value::as_str);
                let of = |name: &str| payload.get(name).and_then(Value::as_str);
                let named = match kind {
                    Some(kind) => format!("{record}: {kind}"),
                    None => record.to_string(),
                };
                *records.entry(named).or_default() += 1;
                if let Some(time) = line.get("timestamp").and_then(time_of) {
                    first = Some(first.map_or(time, |known| known.min(time)));
                    last = Some(last.map_or(time, |known| known.max(time)));
                }
                note(&mut cwds, of("cwd"));
                note(&mut versions, of("cli_version"));
                note(&mut originators, of("originator"));
                note(&mut models, of("model"));
                if record == "session_meta" {
                    if session.is_none() {
                        session = of("id").map(str::to_string);
                    }
                    if let Some(git) = payload.get("git") {
                        let of_git = |name: &str| git.get(name).and_then(text_of);
                        branch = of_git("branch").or(branch.take());
                        commit = of_git("commit_hash").or(commit.take());
                        repository = of_git("repository_url").or(repository.take());
                    }
                }
                match (record, kind) {
                    ("event_msg", Some("user_message")) => asked += 1,
                    ("event_msg", Some("agent_message")) => answered += 1,
                    ("response_item", Some("function_call" | "custom_tool_call")) => calls += 1,
                    ("event_msg", Some("exec_command_end")) => {
                        commands += 1;
                        let code = payload.get("exit_code").and_then(Value::as_i64);
                        if code.is_some_and(|code| code != 0) {
                            failed += 1;
                        }
                    }
                    ("event_msg", Some("patch_apply_end")) => {
                        if payload.get("success").and_then(Value::as_bool) == Some(true) {
                            patches += 1;
                        }
                    }
                    ("event_msg", Some("thread_name_updated")) => {
                        thread = of("thread_name").map(str::to_string).or(thread.take());
                    }
                    _ => {}
                }
                Ok(())
            })?;
            let mut entry = blank(source, &CODEX_SESSION_FIELDS);
            put(&mut entry, "session_id", json!(session));
            put(
                &mut entry,
                "session_file_id",
                json!(file_stem(&source.original_path)),
            );
            put(&mut entry, "cwds", json!(cwds));
            put(&mut entry, "cli_versions", json!(versions));
            put(&mut entry, "originators", json!(originators));
            put(&mut entry, "models", json!(models));
            put(&mut entry, "git_branch", json!(branch));
            put(&mut entry, "git_commit", json!(commit));
            put(&mut entry, "git_repository", json!(repository));
            put(&mut entry, "first_time", json!(first));
            put(&mut entry, "last_time", json!(last));
            put(&mut entry, "lines", json!(lines));
            put(&mut entry, "user_messages", json!(asked));
            put(&mut entry, "agent_messages", json!(answered));
            put(&mut entry, "tool_calls", json!(calls));
            put(&mut entry, "commands_run", json!(commands));
            put(&mut entry, "commands_failed", json!(failed));
            put(&mut entry, "patches_applied", json!(patches));
            put(&mut entry, "thread_name", json!(thread));
            put(&mut entry, "records", json!(records));
            if unread > 0 {
                put(
                    &mut entry,
                    "error",
                    json!(format!("{unread} of its lines are not JSON")),
                );
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

pub struct CodexHistory;

const CODEX_HISTORY_FIELDS: [&str; 8] = [
    "source",
    "username",
    "user_sid",
    "line",
    "timestamp",
    "session_id",
    "text",
    "error",
];

impl Parser for CodexHistory {
    fn artifact_id(&self) -> &'static str {
        "codex_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CODEX_HISTORY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            each_line(source, &mut |number, read, _| {
                let mut entry = blank(source, &CODEX_HISTORY_FIELDS);
                put(&mut entry, "line", json!(number));
                match read {
                    Err(reason) => put(&mut entry, "error", json!(reason)),
                    Ok(line) => {
                        put(
                            &mut entry,
                            "timestamp",
                            json!(line.get("ts").and_then(time_of)),
                        );
                        put(
                            &mut entry,
                            "session_id",
                            json!(line.get("session_id").and_then(text_of)),
                        );
                        put(
                            &mut entry,
                            "text",
                            json!(line.get("text").and_then(text_of)),
                        );
                    }
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

pub struct AiToolCredentials;

const CREDENTIAL_FIELDS: [&str; 11] = [
    "source", "username", "user_sid", "tool", "size", "created", "modified", "accessed", "changed",
    "sha256", "error",
];

impl Parser for AiToolCredentials {
    fn artifact_id(&self) -> &'static str {
        "ai_tool_credentials"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CREDENTIAL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &CREDENTIAL_FIELDS);
            let lower = source.original_path.to_ascii_lowercase().replace('/', "\\");
            let tool = if lower.contains("\\.claude\\") {
                Some("claude_code")
            } else if lower.contains("\\.codex\\") {
                Some("codex")
            } else {
                None
            };
            put(&mut entry, "tool", json!(tool));
            put(&mut entry, "created", json!(source.created));
            put(&mut entry, "modified", json!(source.modified));
            put(&mut entry, "accessed", json!(source.accessed));
            put(&mut entry, "changed", json!(source.changed));
            // The file is read to be counted and hashed, and for nothing
            // else: none of it is reported.
            match source.open() {
                Err(e) => put(&mut entry, "error", json!(e.to_string())),
                Ok(file) => {
                    let mut reader = BufReader::new(file);
                    let mut hash = Sha256::new();
                    let mut size = 0u64;
                    let mut failed = None;
                    loop {
                        match reader.fill_buf() {
                            Ok([]) => break,
                            Ok(bytes) => {
                                hash.update(bytes);
                                let read = bytes.len();
                                size += read as u64;
                                reader.consume(read);
                            }
                            Err(e) => {
                                failed = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    match failed {
                        Some(reason) => put(&mut entry, "error", json!(reason)),
                        None => {
                            let digest: String =
                                hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
                            put(&mut entry, "sha256", json!(digest));
                            put(&mut entry, "size", json!(source.size.unwrap_or(size)));
                        }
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

    fn lines(all: &[Value]) -> Vec<u8> {
        let mut out = String::new();
        for line in all {
            out.push_str(&line.to_string());
            out.push('\n');
        }
        out.into_bytes()
    }

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const TRANSCRIPT: &str =
        "C:\\Users\\ada\\.claude\\projects\\D--work-site\\11111111-2222-3333-4444-555555555555.jsonl";

    fn transcript() -> Vec<u8> {
        let common = |kind: &str, uuid: &str| {
            json!({
                "type": kind, "uuid": uuid, "parentUuid": null, "sessionId": "session-1",
                "timestamp": "2024-03-01T10:20:30.250Z", "cwd": "D:\\work\\site", "gitBranch": "main",
                "version": "2.1.337", "entrypoint": "cli", "isSidechain": false, "userType": "external"
            })
        };
        let with = |mut line: Value, more: Value| {
            line.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            line
        };
        let mut raw = lines(&[
            with(
                common("user", "u1"),
                json!({"message": {"role": "user", "content": "add a page"}, "permissionMode": "auto"}),
            ),
            with(
                common("assistant", "a1"),
                json!({
                    "requestId": "req-1",
                    "message": {
                        "role": "assistant", "model": "example-model", "stop_reason": "tool_use",
                        "usage": {"input_tokens": 12, "output_tokens": 34, "cache_read_input_tokens": 5,
                                  "cache_creation_input_tokens": 6},
                        "content": [
                            {"type": "thinking", "thinking": "a page is needed"},
                            {"type": "text", "text": "I will add it."},
                            {"type": "tool_use", "id": "t1", "name": "Write",
                             "input": {"file_path": "D:\\work\\site\\page.html", "content": "<p>hi</p>"}},
                            {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "dir"}}
                        ]
                    },
                    "permissionDecision": {"source": "config"}
                }),
            ),
            with(
                common("user", "u2"),
                json!({"message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t2", "is_error": true,
                     "content": [{"type": "text", "text": "not found"}]}
                ]}}),
            ),
            json!({"type": "ai-title", "sessionId": "session-1", "aiTitle": "Add a page"}),
            json!({"type": "cost-state", "totalCostUSD": 0.25}),
            json!({"type": "something-new", "payload": [1, 2, 3]}),
        ]);
        raw.extend_from_slice(b"\n{not json\n");
        raw
    }

    #[test]
    fn each_line_of_a_transcript_is_an_entry_and_none_is_dropped() {
        let entries = ClaudeCodeMessages
            .parse(&[SourceFile::from_bytes(TRANSCRIPT, transcript())])
            .unwrap();
        crate::assert_declared_fields(
            "claude_code_messages",
            ClaudeCodeMessages.fields(),
            &entries,
        );
        assert!(ClaudeCodeMessages.streamed());
        assert_eq!(entries.len(), 7);

        let asked = &entries[0];
        assert_eq!(asked["username"], "ada");
        assert_eq!(asked["project_folder"], "D--work-site");
        assert_eq!(asked["line"], 1);
        assert_eq!(asked["record"], "user");
        assert_eq!(asked["timestamp"], WHEN);
        assert_eq!(asked["session_id"], "session-1");
        assert_eq!(asked["cwd"], "D:\\work\\site");
        assert_eq!(asked["git_branch"], "main");
        assert_eq!(asked["version"], "2.1.337");
        assert_eq!(asked["entrypoint"], "cli");
        assert_eq!(asked["role"], "user");
        assert_eq!(asked["text"], "add a page");
        assert_eq!(asked["permission_mode"], "auto");
        assert_eq!(asked["tool_calls"], json!([]));
        assert_eq!(asked["raw"], Value::Null);

        let did = &entries[1];
        assert_eq!(did["record"], "assistant");
        assert_eq!(did["model"], "example-model");
        assert_eq!(did["text"], "I will add it.");
        assert_eq!(did["thinking"], "a page is needed");
        assert_eq!(did["tool_calls"].as_array().unwrap().len(), 2);
        assert_eq!(did["tool_calls"][0]["name"], "Write");
        assert_eq!(did["tool_calls"][0]["input"]["content"], "<p>hi</p>");
        assert_eq!(did["commands"], json!(["dir"]));
        assert_eq!(did["file_paths"], json!(["D:\\work\\site\\page.html"]));
        assert_eq!(did["stop_reason"], "tool_use");
        assert_eq!(did["request_id"], "req-1");
        assert_eq!(did["input_tokens"], 12);
        assert_eq!(did["output_tokens"], 34);
        assert_eq!(did["cache_read_tokens"], 5);
        assert_eq!(did["cache_creation_tokens"], 6);
        assert_eq!(did["permission_source"], "config");

        let came_back = &entries[2];
        assert_eq!(came_back["text"], Value::Null);
        assert_eq!(
            came_back["tool_results"],
            json!([{"tool_use_id": "t2", "is_error": true, "text": "not found"}])
        );

        // The kinds the program keeps for itself are given as stored.
        assert_eq!(entries[3]["record"], "ai-title");
        assert_eq!(entries[3]["title"], "Add a page");
        assert!(entries[3]["raw"].as_str().unwrap().contains("aiTitle"));
        assert_eq!(entries[5]["record"], "something-new");
        assert_eq!(
            entries[5]["raw"],
            "{\"payload\":[1,2,3],\"type\":\"something-new\"}"
        );
        // And a line that is not JSON, with why.
        assert_eq!(entries[6]["line"], 8);
        assert_eq!(entries[6]["raw"], "{not json");
        assert!(entries[6]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
    }

    #[test]
    fn a_transcript_is_summed_up() {
        let entries = ClaudeCodeSessions
            .parse(&[SourceFile::from_bytes(TRANSCRIPT, transcript())])
            .unwrap();
        crate::assert_declared_fields("claude_code_sessions", &CLAUDE_SESSION_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let session = &entries[0];
        assert_eq!(session["project_folder"], "D--work-site");
        assert_eq!(
            session["session_id"],
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(session["cwds"], json!(["D:\\work\\site"]));
        assert_eq!(session["versions"], json!(["2.1.337"]));
        assert_eq!(session["entrypoints"], json!(["cli"]));
        assert_eq!(session["models"], json!(["example-model"]));
        assert_eq!(session["first_time"], WHEN);
        assert_eq!(session["last_time"], WHEN);
        assert_eq!(session["lines"], 7);
        // The line that carries a tool's result back is not a request.
        assert_eq!(session["user_prompts"], 1);
        assert_eq!(session["assistant_messages"], 1);
        assert_eq!(session["tool_calls"], 2);
        assert_eq!(session["commands_run"], 1);
        assert_eq!(session["files_named"], 1);
        assert_eq!(session["title"], "Add a page");
        assert_eq!(session["total_cost_usd"], 0.25);
        assert_eq!(session["records"]["user"], 2);
        assert_eq!(session["records"]["something-new"], 1);
        assert_eq!(session["error"], "1 of its lines are not JSON");
    }

    #[test]
    fn requests_typed_are_listed_with_what_was_pasted() {
        let raw = lines(&[
            json!({"display": "fix the [Pasted text #1]", "timestamp": WHEN, "project": "D:\\work\\site",
                   "sessionId": "session-1",
                   "pastedContents": {"1": {"id": 1, "type": "text", "content": "error on line 3"}}}),
            json!({"display": "thanks", "timestamp": 1_709_288_431, "project": "D:\\work\\site",
                   "pastedContents": {}}),
        ]);
        let entries = ClaudeCodeHistory
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.claude\\history.jsonl",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("claude_code_history", &CLAUDE_HISTORY_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["display"], "fix the [Pasted text #1]");
        assert_eq!(entries[0]["timestamp"], WHEN);
        assert_eq!(entries[0]["project"], "D:\\work\\site");
        assert_eq!(entries[0]["session_id"], "session-1");
        assert_eq!(
            entries[0]["pasted"],
            json!([{"id": 1, "type": "text", "content": "error on line 3", "content_hash": null}])
        );
        // A count of seconds is read as one.
        assert_eq!(entries[1]["timestamp"], 1_709_288_431_000i64);
        assert_eq!(entries[1]["pasted"], json!([]));
    }

    const ROLLOUT: &str =
        "C:\\Users\\ada\\.codex\\sessions\\2024\\03\\01\\rollout-2024-03-01T10-20-30-abc.jsonl";

    fn rollout() -> Vec<u8> {
        let at = "2024-03-01T10:20:30.250Z";
        lines(&[
            json!({"timestamp": at, "type": "session_meta", "payload": {
                "id": "codex-session-1", "cwd": "D:\\work\\site", "cli_version": "0.174.0",
                "originator": "codex-tui", "source": "cli", "model_provider": "example",
                "git": {"branch": "main", "commit_hash": "abc123", "repository_url": "https://git.example/site"}}}),
            json!({"timestamp": at, "type": "turn_context", "payload": {
                "cwd": "D:\\work\\site", "model": "example-model", "approval_policy": "on-request"}}),
            json!({"timestamp": at, "type": "event_msg", "payload": {"type": "user_message", "message": "add a page"}}),
            json!({"timestamp": at, "type": "response_item", "payload": {
                "type": "function_call", "name": "shell", "call_id": "c1", "arguments": "{\"command\":[\"dir\"]}"}}),
            json!({"timestamp": at, "type": "event_msg", "payload": {
                "type": "exec_command_end", "call_id": "c1", "turn_id": "turn-1", "command": ["cmd", "/c", "dir"],
                "cwd": "D:\\work\\site", "exit_code": 1, "stdout": "", "stderr": "not found", "status": "failed",
                "duration": {"secs": 2, "nanos": 500_000_000}}}),
            json!({"timestamp": at, "type": "event_msg", "payload": {
                "type": "patch_apply_end", "call_id": "c2", "success": true,
                "changes": {"D:\\work\\site\\page.html": {"type": "add", "content": "<p>hi</p>"}}}}),
            json!({"timestamp": at, "type": "response_item", "payload": {
                "type": "reasoning", "summary": [], "encrypted_content": "gAAAA"}}),
            json!({"timestamp": at, "type": "response_item", "payload": {
                "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done."}]}}),
            json!({"timestamp": at, "type": "event_msg", "payload": {"type": "agent_message", "message": "Done."}}),
            json!({"timestamp": at, "type": "event_msg", "payload": {"type": "thread_name_updated", "thread_name": "Add a page"}}),
            json!({"timestamp": at, "type": "world_state", "payload": {"state": {"model": "example-model"}}}),
        ])
    }

    #[test]
    fn each_line_of_a_codex_session_is_an_entry() {
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(ROLLOUT, rollout())])
            .unwrap();
        crate::assert_declared_fields("codex_events", &CODEX_EVENT_FIELDS, &entries);
        assert_eq!(entries.len(), 11);
        let began = &entries[0];
        assert_eq!(began["record"], "session_meta");
        assert_eq!(began["session_id"], "codex-session-1");
        assert_eq!(began["timestamp"], WHEN);
        assert_eq!(began["cli_version"], "0.174.0");
        assert_eq!(began["originator"], "codex-tui");
        assert_eq!(began["session_source"], "cli");
        assert_eq!(began["git_branch"], "main");
        assert_eq!(began["git_commit"], "abc123");
        assert_eq!(began["git_repository"], "https://git.example/site");
        assert_eq!(began["raw"], Value::Null);
        assert_eq!(entries[1]["model"], "example-model");
        assert_eq!(entries[1]["approval_policy"], "on-request");
        // Every later line carries the session the file began with.
        assert_eq!(entries[2]["session_id"], "codex-session-1");
        assert_eq!(entries[2]["kind"], "user_message");
        assert_eq!(entries[2]["text"], "add a page");
        assert_eq!(entries[3]["name"], "shell");
        assert_eq!(entries[3]["arguments"], "{\"command\":[\"dir\"]}");
        let ran = &entries[4];
        assert_eq!(ran["kind"], "exec_command_end");
        assert_eq!(ran["command"], json!(["cmd", "/c", "dir"]));
        assert_eq!(ran["cwd"], "D:\\work\\site");
        assert_eq!(ran["exit_code"], 1);
        assert_eq!(ran["stderr"], "not found");
        assert_eq!(ran["status"], "failed");
        assert_eq!(ran["duration_ms"], 2500);
        assert_eq!(ran["turn_id"], "turn-1");
        let patched = &entries[5];
        assert_eq!(patched["success"], true);
        assert_eq!(patched["changes"][0]["path"], "D:\\work\\site\\page.html");
        assert_eq!(patched["changes"][0]["type"], "add");
        assert_eq!(patched["changes"][0]["content"], "<p>hi</p>");
        assert_eq!(entries[6]["encrypted"], true);
        assert_eq!(entries[7]["role"], "assistant");
        assert_eq!(entries[7]["text"], "Done.");
        assert_eq!(entries[7]["encrypted"], false);
        assert_eq!(entries[9]["thread_name"], "Add a page");
        // A kind not known here is given as stored.
        assert_eq!(entries[10]["record"], "world_state");
        assert!(entries[10]["raw"].as_str().unwrap().contains("world_state"));

        let sessions = CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, rollout())])
            .unwrap();
        crate::assert_declared_fields("codex_sessions", &CODEX_SESSION_FIELDS, &sessions);
        let session = &sessions[0];
        assert_eq!(session["session_id"], "codex-session-1");
        assert_eq!(session["cwds"], json!(["D:\\work\\site"]));
        assert_eq!(session["cli_versions"], json!(["0.174.0"]));
        assert_eq!(session["originators"], json!(["codex-tui"]));
        assert_eq!(session["models"], json!(["example-model"]));
        assert_eq!(session["git_branch"], "main");
        assert_eq!(session["lines"], 11);
        assert_eq!(session["user_messages"], 1);
        assert_eq!(session["agent_messages"], 1);
        assert_eq!(session["tool_calls"], 1);
        assert_eq!(session["commands_run"], 1);
        assert_eq!(session["commands_failed"], 1);
        assert_eq!(session["patches_applied"], 1);
        assert_eq!(session["thread_name"], "Add a page");
        assert_eq!(session["records"]["event_msg: exec_command_end"], 1);
        assert_eq!(session["records"]["world_state"], 1);
        assert_eq!(session["error"], Value::Null);
    }

    #[test]
    fn codex_requests_and_the_sign_in_files() {
        let raw = lines(&[
            json!({"session_id": "codex-session-1", "ts": 1_709_288_430, "text": "add a page"}),
        ]);
        let entries = CodexHistory
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\.codex\\history.jsonl",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("codex_history", &CODEX_HISTORY_FIELDS, &entries);
        assert_eq!(entries[0]["timestamp"], 1_709_288_430_000i64);
        assert_eq!(entries[0]["session_id"], "codex-session-1");
        assert_eq!(entries[0]["text"], "add a page");

        let mut file = SourceFile::from_bytes("C:\\Users\\ada\\.codex\\auth.json", b"abc".to_vec());
        file.modified = Some(WHEN);
        let entries = AiToolCredentials
            .parse(&[
                file,
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\.claude\\.credentials.json",
                    b"{\"token\":\"made up\"}".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("ai_tool_credentials", &CREDENTIAL_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["tool"], "codex");
        assert_eq!(entries[0]["size"], 3);
        assert_eq!(entries[0]["modified"], WHEN);
        assert_eq!(
            entries[0]["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[1]["tool"], "claude_code");
        // Nothing of what the file holds is in its entry.
        assert!(!entries[1].to_string().contains("made up"));
    }

    #[test]
    fn times_are_read_however_they_are_written() {
        assert_eq!(written_time("2024-03-01T10:20:30.250Z"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T10:20:30Z"), Some(WHEN - 250));
        assert_eq!(written_time("2024-03-01T10:20:30.2501234Z"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T05:20:30.250-05:00"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T11:20:30.250+0100"), Some(WHEN));
        assert_eq!(written_time("yesterday"), None);
        assert_eq!(written_time("2024-13-01T10:20:30Z"), None);
        assert_eq!(time_of(&json!(WHEN)), Some(WHEN));
        assert_eq!(time_of(&json!(1_709_288_430)), Some(1_709_288_430_000));
        assert_eq!(time_of(&json!(0)), None);
        assert_eq!(project_folder(TRANSCRIPT), Some("D--work-site"));
        assert_eq!(
            project_folder("C:\\Users\\ada\\.claude\\projects\\p\\s\\subagents\\a.jsonl"),
            Some("p")
        );
        assert_eq!(project_folder("C:\\Users\\ada\\x.jsonl"), None);
    }
}
