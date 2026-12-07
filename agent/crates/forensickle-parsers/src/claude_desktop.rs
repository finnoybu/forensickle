//! What the Claude desktop app keeps of the work done in it, and the logs
//! Claude Code keeps of the connectors it talks to.
//!
//! The app's agent sessions are kept in the form of Claude Code's
//! transcripts and are read by the same code: `claude_desktop_messages`
//! and `claude_desktop_transcripts` are `claude_code_messages` and
//! `claude_code_sessions` over the app's files (see `ai_tools`). What is
//! here is the rest.
//!
//! No reference tool reads any of this, so these artifacts are
//! experimental. The app's ordinary conversations are not among them: it
//! keeps those in LevelDB stores, which nothing here reads yet. Files
//! that hold a key or a token (`.audit-key`, the cookie store, the SSH
//! state) are not read at all.
//!
//! Every artifact's entries begin with `source`, `username` and
//! `user_sid` and end with `error`. Times are UTC epoch milliseconds
//! unless said otherwise.
//!
//! `claude_desktop_sessions`: the file the app keeps for each agent
//! session, beside the session's folder.
//!   session_id, cli_session_id, title, initial_message
//!   created_at, last_activity_at, cwd, model, session_type
//!   account_name, email_address
//!   is_archived, scheduled_task_id, process_name, vm_process_name
//!   user_selected_folders, user_approved_file_access_paths,
//!   file_delete_approved_mounts, folder_mount_names,
//!   resolved_folder_kinds
//!                       the folders the session was given, as stored
//!   egress_allowed_domains, web_fetch_allowed_urls
//!   fs_detected_files   files the app saw the session make, as stored
//!   memory_enabled, plugins_enabled, skills_enabled, host_loop_mode,
//!   chrome_tab_group_id
//!   mcp_servers         each connector set for the session: its name,
//!                       address, id and how many tools it offers
//!   enabled_tools       the tools switched on
//!   slash_commands      as stored
//!   system_prompt_length, system_prompt_sha256
//!                       the instructions the session ran under are long
//!                       and the app's own, so their length and hash are
//!                       given and the words are not
//!   not_given           the names of fields the file has that are not
//!                       reported: long text of the app's own
//!   other               whatever else the file holds, as stored
//!   file_modified
//!
//! `claude_desktop_logs`: the app's logs, a line to an entry.
//!   log                 the log's file name
//!   line, text
//!   time_written        the date and time the line begins with, as
//!                       written. The logs do not say what zone it is in,
//!                       so it is not made a UTC time.
//!   level, component    the words in square brackets after the time
//!
//! `claude_desktop_scheduled_tasks`: what the app is set to run on a
//! schedule.
//!   record              `skill`: the instructions of a task, a
//!                       `SKILL.md` in a folder named for the task.
//!                       `schedule`: one task of a file's
//!                       `scheduledTasks` list.
//!   task_name           the folder a skill is in
//!   front_matter, text  of a skill
//!   task                of a schedule, as stored
//!   size, created, modified, sha256
//!
//! `claude_desktop_pending_uploads`: files waiting to be sent.
//!   name, upload_id, stamp
//!                       the name, and the id and time it begins with
//!   size, created, modified, accessed, changed, sha256
//!
//! `claude_code_connector_logs`: the log Claude Code keeps of each
//! connector, for each folder it was run in.
//!   project_folder      the folder the logs are under, named for where
//!                       Claude Code was run
//!   connector           the connector, from the folder's name
//!   line, timestamp, session_id, cwd
//!   debug, error_text   the line's message, by which kind it is
//!   raw                 a line that is not JSON, or has more than these,
//!                       as written

use forensickle_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ai_tool_stores::{file_name, front_matter, log_text, put_file, under};
use crate::ai_tools::{blank, each_line, put, time_of};
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

fn read_json(source: &SourceFile) -> Result<Value, String> {
    crate::lnk::bytes_of(source)
        .map_err(|e| e.to_string())
        .and_then(|bytes| {
            serde_json::from_slice::<Value>(&bytes).map_err(|e| format!("not JSON: {e}"))
        })
}

const SESSION_FIELDS: [&str; 40] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "cli_session_id",
    "title",
    "initial_message",
    "created_at",
    "last_activity_at",
    "cwd",
    "model",
    "session_type",
    "account_name",
    "email_address",
    "is_archived",
    "scheduled_task_id",
    "process_name",
    "vm_process_name",
    "user_selected_folders",
    "user_approved_file_access_paths",
    "file_delete_approved_mounts",
    "folder_mount_names",
    "resolved_folder_kinds",
    "egress_allowed_domains",
    "web_fetch_allowed_urls",
    "fs_detected_files",
    "memory_enabled",
    "plugins_enabled",
    "skills_enabled",
    "host_loop_mode",
    "chrome_tab_group_id",
    "mcp_servers",
    "enabled_tools",
    "slash_commands",
    "system_prompt_length",
    "system_prompt_sha256",
    "not_given",
    "other",
    "file_modified",
    "error",
];

/// A session file's fields that are given as stored, and under what name.
const SESSION_AS_STORED: [(&str, &str); 27] = [
    ("sessionId", "session_id"),
    ("cliSessionId", "cli_session_id"),
    ("title", "title"),
    ("initialMessage", "initial_message"),
    ("cwd", "cwd"),
    ("model", "model"),
    ("sessionType", "session_type"),
    ("accountName", "account_name"),
    ("emailAddress", "email_address"),
    ("isArchived", "is_archived"),
    ("scheduledTaskId", "scheduled_task_id"),
    ("processName", "process_name"),
    ("vmProcessName", "vm_process_name"),
    ("userSelectedFolders", "user_selected_folders"),
    (
        "userApprovedFileAccessPaths",
        "user_approved_file_access_paths",
    ),
    ("fileDeleteApprovedMounts", "file_delete_approved_mounts"),
    ("folderMountNames", "folder_mount_names"),
    ("resolvedFolderKinds", "resolved_folder_kinds"),
    ("egressAllowedDomains", "egress_allowed_domains"),
    ("webFetchAllowedUrls", "web_fetch_allowed_urls"),
    ("fsDetectedFiles", "fs_detected_files"),
    ("memoryEnabled", "memory_enabled"),
    ("pluginsEnabled", "plugins_enabled"),
    ("skillsEnabled", "skills_enabled"),
    ("hostLoopMode", "host_loop_mode"),
    ("chromeTabGroupId", "chrome_tab_group_id"),
    ("slashCommands", "slash_commands"),
];

/// Fields that are long text of the app's own and say nothing of what
/// was done: named in `not_given`, and left in the file.
const SESSION_NOT_GIVEN: [&str; 5] = [
    "coworkSyspromptMap",
    "spVariantPrompts",
    "memoryGuidelinesTemplate",
    "systemPromptRendererAppends",
    "orgCliExecPolicies",
];

pub struct ClaudeDesktopSessions;

impl Parser for ClaudeDesktopSessions {
    fn artifact_id(&self) -> &'static str {
        "claude_desktop_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &SESSION_FIELDS);
            put(&mut entry, "file_modified", json!(source.modified));
            let mut held = match read_json(source) {
                Ok(Value::Object(held)) => held,
                Ok(_) => {
                    put(&mut entry, "error", json!("not a JSON object"));
                    entries.push(Value::Object(entry));
                    continue;
                }
                Err(reason) => {
                    put(&mut entry, "error", json!(reason));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            for (stored, field) in SESSION_AS_STORED {
                if let Some(value) = held.remove(stored) {
                    // Addresses the session may fetch are given without
                    // what they carry after a `?`, or a name before the
                    // host.
                    let value = match field {
                        "web_fetch_allowed_urls" => crate::ai_tools::bare_addresses(value),
                        _ => value,
                    };
                    put(&mut entry, field, value);
                }
            }
            for (stored, field) in [
                ("createdAt", "created_at"),
                ("lastActivityAt", "last_activity_at"),
            ] {
                if let Some(value) = held.remove(stored) {
                    put(&mut entry, field, json!(time_of(&value)));
                }
            }
            if let Some(Value::Array(servers)) = held.remove("remoteMcpServersConfig") {
                let named: Vec<Value> = servers
                    .iter()
                    .map(|server| {
                        json!({
                            "name": server.get("name"),
                            "url": server.get("url").cloned().map(crate::ai_tools::bare_addresses),
                            "uuid": server.get("uuid"),
                            "tools": server.get("tools").and_then(Value::as_array).map(Vec::len),
                        })
                    })
                    .collect();
                put(&mut entry, "mcp_servers", json!(named));
            }
            if let Some(Value::Object(tools)) = held.remove("enabledMcpTools") {
                let on: Vec<&String> = tools
                    .iter()
                    .filter(|(_, value)| value.as_bool() == Some(true))
                    .map(|(name, _)| name)
                    .collect();
                put(&mut entry, "enabled_tools", json!(on));
            }
            // The prompt is given by its length and hash whatever it is
            // stored as: text as its own bytes, anything else as the JSON
            // it was written as.
            if let Some(prompt) = held.remove("systemPrompt").filter(|p| !p.is_null()) {
                let bytes = match &prompt {
                    Value::String(text) => text.clone().into_bytes(),
                    other => other.to_string().into_bytes(),
                };
                let digest: String = Sha256::digest(&bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                put(&mut entry, "system_prompt_length", json!(bytes.len()));
                put(&mut entry, "system_prompt_sha256", json!(digest));
            }
            let mut left_out: Vec<String> = SESSION_NOT_GIVEN
                .into_iter()
                .filter(|name| held.remove(*name).is_some())
                .map(str::to_string)
                .collect();
            // A name not seen before that speaks of a prompt, a key or a
            // token is named and not given: what is new is not assumed to
            // be harmless.
            let guarded: Vec<String> = held
                .keys()
                .filter(|name| {
                    let name = name.to_ascii_lowercase();
                    [
                        "prompt",
                        "token",
                        "secret",
                        "password",
                        "apikey",
                        "api_key",
                        "credential",
                    ]
                    .iter()
                    .any(|word| name.contains(word))
                })
                .cloned()
                .collect();
            for name in guarded {
                held.remove(&name);
                left_out.push(name);
            }
            if !left_out.is_empty() {
                put(&mut entry, "not_given", json!(left_out));
            }
            if !held.is_empty() {
                put(&mut entry, "other", Value::Object(held));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const LOG_FIELDS: [&str; 10] = [
    "source",
    "username",
    "user_sid",
    "log",
    "line",
    "time_written",
    "level",
    "component",
    "text",
    "error",
];

/// The date and time a log line begins with, as written, and what
/// follows it. The app's logs write it four ways: with `-` or `/` in the
/// date, with or without a fraction of a second, and bare or after `[`.
fn stamp(line: &str) -> Option<(&str, &str)> {
    let body = line.strip_prefix('[').unwrap_or(line);
    let bytes = body.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let mark = bytes[4];
    let shaped = (mark == b'-' || mark == b'/')
        && bytes[..19].iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == mark,
            10 => *byte == b' ',
            13 | 16 => *byte == b':',
            _ => byte.is_ascii_digit(),
        });
    if !shaped {
        return None;
    }
    let mut end = 19;
    if bytes.get(19) == Some(&b'.') {
        let digits = bytes[20..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits > 0 {
            end = 20 + digits;
        }
    }
    Some((&body[..end], &body[end..]))
}

/// A word in square brackets at the start, and what follows it.
fn bracketed(rest: &str) -> Option<(&str, &str)> {
    let inner = rest.trim_start().strip_prefix('[')?;
    let (word, after) = inner.split_once(']')?;
    (!word.is_empty() && word.len() <= 64 && !word.contains('[')).then_some((word, after))
}

pub struct ClaudeDesktopLogs;

impl Parser for ClaudeDesktopLogs {
    fn artifact_id(&self) -> &'static str {
        "claude_desktop_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &LOG_FIELDS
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
                    let mut entry = blank(source, &LOG_FIELDS);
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
                let mut entry = blank(source, &LOG_FIELDS);
                put(&mut entry, "log", json!(log));
                put(&mut entry, "line", json!(index + 1));
                if let Some((written, rest)) = stamp(line) {
                    put(&mut entry, "time_written", json!(written));
                    if let Some((level, after)) = bracketed(rest) {
                        put(&mut entry, "level", json!(level));
                        if let Some((component, _)) = bracketed(after) {
                            put(&mut entry, "component", json!(component));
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

const TASK_FIELDS: [&str; 13] = [
    "source",
    "username",
    "user_sid",
    "record",
    "task_name",
    "front_matter",
    "text",
    "task",
    "size",
    "created",
    "modified",
    "sha256",
    "error",
];

pub struct ClaudeDesktopScheduledTasks;

impl Parser for ClaudeDesktopScheduledTasks {
    fn artifact_id(&self) -> &'static str {
        "claude_desktop_scheduled_tasks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TASK_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            if name.eq_ignore_ascii_case("SKILL.md") {
                let mut entry = blank(source, &TASK_FIELDS);
                put(&mut entry, "record", json!("skill"));
                let folder = source
                    .original_path
                    .rsplit(['\\', '/'])
                    .nth(1)
                    .map(str::to_string);
                put(&mut entry, "task_name", json!(folder));
                if let Some(bytes) = put_file(&mut entry, source, true) {
                    if let Ok(text) = String::from_utf8(bytes) {
                        put(&mut entry, "front_matter", json!(front_matter(&text)));
                        put(&mut entry, "text", json!(text));
                    }
                }
                // Of a file's four times, these two are given.
                entry.remove("accessed");
                entry.remove("changed");
                entries.push(Value::Object(entry));
                continue;
            }
            // Any other file is of interest only if it lists tasks. Most
            // of the app's files do not, and they give no entry.
            let Ok(held) = read_json(source) else {
                continue;
            };
            let Some(tasks) = held.get("scheduledTasks").and_then(Value::as_array) else {
                continue;
            };
            for task in tasks {
                let mut entry = blank(source, &TASK_FIELDS);
                put(&mut entry, "record", json!("schedule"));
                put(&mut entry, "task", task.clone());
                put(&mut entry, "modified", json!(source.modified));
                put(&mut entry, "created", json!(source.created));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const UPLOAD_FIELDS: [&str; 13] = [
    "source",
    "username",
    "user_sid",
    "name",
    "upload_id",
    "stamp",
    "size",
    "created",
    "modified",
    "accessed",
    "changed",
    "sha256",
    "error",
];

pub struct ClaudeDesktopPendingUploads;

impl Parser for ClaudeDesktopPendingUploads {
    fn artifact_id(&self) -> &'static str {
        "claude_desktop_pending_uploads"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &UPLOAD_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = blank(source, &UPLOAD_FIELDS);
            let name = file_name(&source.original_path);
            put(&mut entry, "name", json!(name));
            // `<id>-<milliseconds>_<name>`: the id is 36 characters.
            let id = name.get(..36).filter(|id| {
                id.bytes().enumerate().all(|(at, byte)| match at {
                    8 | 13 | 18 | 23 => byte == b'-',
                    _ => byte.is_ascii_hexdigit(),
                })
            });
            put(&mut entry, "upload_id", json!(id));
            let stamp = id
                .and_then(|_| name.get(36..)?.strip_prefix('-'))
                .and_then(|rest| rest.split(['_', '.']).next()?.parse::<i64>().ok())
                .filter(|count| *count >= 100_000_000_000);
            put(&mut entry, "stamp", json!(stamp));
            put_file(&mut entry, source, false);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

const CONNECTOR_LOG_FIELDS: [&str; 13] = [
    "source",
    "username",
    "user_sid",
    "project_folder",
    "connector",
    "line",
    "timestamp",
    "session_id",
    "cwd",
    "debug",
    "error_text",
    "raw",
    "error",
];

pub struct ClaudeCodeConnectorLogs;

impl Parser for ClaudeCodeConnectorLogs {
    fn artifact_id(&self) -> &'static str {
        "claude_code_connector_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CONNECTOR_LOG_FIELDS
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
            // `...\Cache\<where it was run>\mcp-logs-<connector>\<file>`.
            let (_, parts) = under(&source.original_path, "Cache").unwrap_or_default();
            let folder = parts.first().map(|part| part.to_string());
            let connector = parts
                .get(1)
                .map(|part| part.strip_prefix("mcp-logs-").unwrap_or(part).to_string());
            each_line(source, &mut |number, read, written| {
                let mut entry = blank(source, &CONNECTOR_LOG_FIELDS);
                put(&mut entry, "project_folder", json!(folder));
                put(&mut entry, "connector", json!(connector));
                put(&mut entry, "line", json!(number));
                count += 1;
                match read {
                    Ok(Value::Object(mut held)) => {
                        let mut take = |name: &str| held.remove(name);
                        put(
                            &mut entry,
                            "timestamp",
                            json!(take("timestamp").as_ref().and_then(time_of)),
                        );
                        for (stored, field) in [
                            ("sessionId", "session_id"),
                            ("cwd", "cwd"),
                            ("debug", "debug"),
                            ("error", "error_text"),
                        ] {
                            if let Some(value) = take(stored) {
                                put(&mut entry, field, value);
                            }
                        }
                        // A line with more than these is given whole too.
                        if !held.is_empty() {
                            put(&mut entry, "raw", json!(written));
                        }
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const DATA: &str = "C:\\Users\\ada\\AppData\\Local\\Claude-Data\\app";

    #[test]
    fn what_a_session_file_could_give_away_is_not_given() {
        let file = SourceFile::from_bytes(
            format!("{DATA}\\local-agent-mode-sessions\\a\\b\\local_2.json"),
            json!({
                "sessionId": "local_2",
                // A prompt that is not text is still only its length and hash.
                "systemPrompt": [{"type": "text", "text": "made-up prompt"}],
                "webFetchAllowedUrls": [
                    "https://example.com/feed?key=made-up-key#part",
                    "https://name:made-up-token@example.com/path",
                    "example.com/plain"
                ],
                "remoteMcpServersConfig": [{"name": "Mail", "uuid": "u-1",
                    "url": "https://name:made-up-token@example.com/mcp?access=made-up-key"}],
                // Names not seen before that speak of a secret.
                "plannerPromptOverride": "made-up prompt",
                "connectorAccessToken": "made-up-token",
                "somethingNew": 1
            })
            .to_string()
            .into_bytes(),
        );
        let entries = ClaudeDesktopSessions.parse(&[file]).unwrap();
        crate::assert_declared_fields("claude_desktop_sessions", &SESSION_FIELDS, &entries);
        let entry = &entries[0];
        let written = r#"[{"text":"made-up prompt","type":"text"}]"#;
        assert_eq!(entry["system_prompt_length"], written.len());
        assert_eq!(
            entry["web_fetch_allowed_urls"],
            json!([
                "https://example.com/feed?(removed)",
                "https://(removed)@example.com/path",
                "example.com/plain"
            ])
        );
        assert_eq!(
            entry["mcp_servers"][0]["url"],
            "https://(removed)@example.com/mcp?(removed)"
        );
        assert_eq!(
            entry["not_given"],
            json!(["connectorAccessToken", "plannerPromptOverride"])
        );
        assert_eq!(entry["other"], json!({"somethingNew": 1}));
        // Nothing made up as a secret is anywhere in what is given.
        let all = entry.to_string();
        for secret in ["made-up prompt", "made-up-token", "made-up-key"] {
            assert!(!all.contains(secret), "{secret}");
        }
    }

    #[test]
    fn a_session_file_is_read_and_its_long_text_is_left_in_the_file() {
        let mut file = SourceFile::from_bytes(
            format!("{DATA}\\local-agent-mode-sessions\\a\\b\\local_1.json"),
            json!({
                "sessionId": "local_1", "cliSessionId": "session-9", "title": "Add a page",
                "initialMessage": "add a page", "createdAt": WHEN, "lastActivityAt": WHEN + 9,
                "cwd": "/sessions/x", "model": "made-up-model", "accountName": "Ada", "emailAddress": "ada@example.com",
                "isArchived": false, "userSelectedFolders": ["D:\\work\\site"],
                "egressAllowedDomains": ["example.com"],
                "fsDetectedFiles": [{"fileName": "page.html", "hostPath": "D:\\work\\site\\page.html", "timestamp": WHEN}],
                "remoteMcpServersConfig": [{"name": "Mail", "url": "https://example.com/mcp", "uuid": "u-1",
                                            "tools": [{"name": "a"}, {"name": "b"}], "instructions": "long"}],
                "enabledMcpTools": {"tool-a": true, "tool-b": false},
                "systemPrompt": "abc", "memoryGuidelinesTemplate": "long", "somethingNew": 1
            })
            .to_string()
            .into_bytes(),
        );
        file.modified = Some(WHEN);
        let entries = ClaudeDesktopSessions
            .parse(&[
                file,
                SourceFile::from_bytes(
                    format!("{DATA}\\local-agent-mode-sessions\\a\\b\\local_2.json"),
                    b"[1]".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_desktop_sessions", &SESSION_FIELDS, &entries);
        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["session_id"], "local_1");
        assert_eq!(first["cli_session_id"], "session-9");
        assert_eq!(first["created_at"], WHEN);
        assert_eq!(first["last_activity_at"], WHEN + 9);
        assert_eq!(first["email_address"], "ada@example.com");
        assert_eq!(first["user_selected_folders"], json!(["D:\\work\\site"]));
        assert_eq!(first["fs_detected_files"][0]["fileName"], "page.html");
        assert_eq!(
            first["mcp_servers"],
            json!([{"name": "Mail", "url": "https://example.com/mcp", "uuid": "u-1", "tools": 2}])
        );
        assert_eq!(first["enabled_tools"], json!(["tool-a"]));
        assert_eq!(first["system_prompt_length"], 3);
        assert_eq!(
            first["system_prompt_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(first["not_given"], json!(["memoryGuidelinesTemplate"]));
        assert_eq!(first["other"], json!({"somethingNew": 1}));
        assert_eq!(first["file_modified"], WHEN);
        assert!(!first.to_string().contains("long"));
        assert_eq!(entries[1]["error"], "not a JSON object");
    }

    #[test]
    fn a_log_line_gives_its_time_as_written_and_the_words_in_brackets() {
        let entries = ClaudeDesktopLogs
            .parse(&[SourceFile::from_bytes(
                format!("{DATA}\\logs\\main.log"),
                b"2024-03-01 10:20:30 [info] [updater] checked\r\n  and a second line of it\r\n\r\n2024-03-01 10:20:30.250 [warn] slow\n2024/03/01 10:20:30.250999 [debug]   indented\n[2024-03-01 10:20:30 info host] began\nno time\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("claude_desktop_logs", &LOG_FIELDS, &entries);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0]["log"], "main.log");
        assert_eq!(entries[0]["time_written"], "2024-03-01 10:20:30");
        assert_eq!(entries[0]["level"], "info");
        assert_eq!(entries[0]["component"], "updater");
        assert_eq!(
            entries[0]["text"],
            "2024-03-01 10:20:30 [info] [updater] checked"
        );
        assert_eq!(entries[1]["line"], 2);
        assert_eq!(entries[1]["time_written"], Value::Null);
        assert_eq!(entries[2]["line"], 4);
        assert_eq!(entries[2]["time_written"], "2024-03-01 10:20:30.250");
        assert_eq!(entries[2]["level"], "warn");
        assert_eq!(entries[2]["component"], Value::Null);
        assert_eq!(entries[3]["time_written"], "2024/03/01 10:20:30.250999");
        assert_eq!(entries[3]["level"], "debug");
        assert_eq!(entries[4]["time_written"], "2024-03-01 10:20:30");
        assert_eq!(entries[4]["level"], Value::Null);
        assert_eq!(entries[5]["time_written"], Value::Null);
        assert_eq!(stamp("2024-03/01 10:20:30 x"), None);
    }

    #[test]
    fn scheduled_tasks_are_read_from_skills_and_from_lists() {
        let entries = ClaudeDesktopScheduledTasks
            .parse(&[
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\Claude\\Scheduled\\weekly-report\\SKILL.md",
                    b"---\nname: weekly-report\ndescription: write the report\n---\nWrite it.\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{DATA}\\claude-code-sessions\\a\\b\\scheduled-tasks.json"),
                    br#"{"scheduledTasks":[{"id":"weekly-report","cron":"0 9 * * 1"},{"id":"other"}],"more":true}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{DATA}\\local-agent-mode-sessions\\a\\b\\local_1.json"),
                    br#"{"sessionId":"local_1"}"#.to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_desktop_scheduled_tasks", &TASK_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "skill");
        assert_eq!(entries[0]["task_name"], "weekly-report");
        assert_eq!(
            entries[0]["front_matter"]["description"],
            "write the report"
        );
        assert!(entries[0]["text"]
            .as_str()
            .unwrap()
            .ends_with("Write it.\n"));
        assert_eq!(entries[1]["record"], "schedule");
        assert_eq!(entries[1]["task"]["cron"], "0 9 * * 1");
        assert_eq!(entries[2]["task"], json!({"id": "other"}));
    }

    #[test]
    fn uploads_and_connector_logs_are_read() {
        let uploads = ClaudeDesktopPendingUploads
            .parse(&[
                SourceFile::from_bytes(
                    format!("{DATA}\\pending-uploads\\01234567-89ab-cdef-0123-456789abcdef-{WHEN}_image.png"),
                    b"abc".to_vec(),
                ),
                SourceFile::from_bytes(format!("{DATA}\\pending-uploads\\other.png"), b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("claude_desktop_pending_uploads", &UPLOAD_FIELDS, &uploads);
        assert_eq!(
            uploads[0]["upload_id"],
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert_eq!(uploads[0]["stamp"], WHEN);
        assert_eq!(uploads[0]["size"], 3);
        assert_eq!(uploads[1]["upload_id"], Value::Null);
        assert_eq!(uploads[1]["stamp"], Value::Null);

        let logs = ClaudeCodeConnectorLogs
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\AppData\\Local\\claude-cli-nodejs\\Cache\\D--work-site\\mcp-logs-mail\\2024-03-01T10-20-30-250Z.jsonl",
                b"{\"timestamp\":\"2024-03-01T10:20:30.250Z\",\"sessionId\":\"session-1\",\"cwd\":\"D:\\\\work\\\\site\",\"debug\":\"connected\"}\n{\"timestamp\":\"2024-03-01T10:20:30.250Z\",\"error\":\"refused\",\"extra\":1}\nnot json\n".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("claude_code_connector_logs", &CONNECTOR_LOG_FIELDS, &logs);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0]["project_folder"], "D--work-site");
        assert_eq!(logs[0]["connector"], "mail");
        assert_eq!(logs[0]["timestamp"], WHEN);
        assert_eq!(logs[0]["session_id"], "session-1");
        assert_eq!(logs[0]["debug"], "connected");
        assert_eq!(logs[0]["raw"], Value::Null);
        assert_eq!(logs[1]["error_text"], "refused");
        assert!(logs[1]["raw"].as_str().unwrap().contains("extra"));
        assert_eq!(logs[2]["raw"], "not json");
        assert!(logs[2]["error"].as_str().unwrap().starts_with("not JSON"));
    }
}
