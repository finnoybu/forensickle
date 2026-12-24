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
//!   speaker             who a line of the conversation is from. Claude
//!                       Code writes much as the user that no person
//!                       typed, so `record` and `role` do not say:
//!                         human             a request a person typed
//!                         slash_command     a command a person typed
//!                         human_attachment  a picture or file a person
//!                                           sent with no words
//!                         queued_human      a request typed while the
//!                                           program was busy, which is
//!                                           kept in an attachment
//!                         tool_result       what a tool gave back
//!                         notification      a notice of a task finished
//!                         notice            a note of the program's own
//!                         program_output    a command's output, put into
//!                                           the conversation
//!                         interruption      the program's note that a
//!                                           person stopped a request
//!                         compact_summary   the program's summary of what
//!                                           was said before
//!                         helper_task       the task a session gave to a
//!                                           helper it started
//!                         helper_notice     a note of the program's own
//!                                           in a helper's transcript
//!                         empty             a line of the user's with
//!                                           nothing in it
//!                         assistant, assistant_helper
//!                                           the model, and the model as
//!                                           a helper
//!                         api_error         an error, written as a reply
//!   timestamp, session_id, uuid, parent_uuid
//!   is_sidechain, agent_id
//!                       set on what a helper started by the session did
//!   is_meta, is_compact_summary, origin_kind
//!                       as stored: what `speaker` is worked out from
//!   cwd, git_branch     the folder and branch the session was in
//!   version, entrypoint the program's version, and how it was started:
//!                       `cli` in a terminal, `claude-vscode` in VS Code
//!   role, model
//!   message_id          the reply a line is part of. A reply is written a
//!                       line to each of its parts, and every line of it
//!                       repeats the tokens the whole reply used: summing
//!                       tokens over lines counts a reply several times
//!   text                the words of the message
//!   thinking            the model's reasoning, where it is kept
//!   tool_calls          each thing the model did: `id`, `name` and the
//!                       `input` it gave
//!   commands            the commands among those, by themselves
//!   file_paths          the files among those, by themselves
//!   tool_results        what came back from each: `tool_use_id`,
//!                       `is_error`, `text`, and `content_types`, which
//!                       says what a result with no words holds (a
//!                       picture, for one)
//!   other_paths         a file the line names otherwise: one attached,
//!                       or one the program kept a copy of before
//!                       changing it
//!   attachment_type     what kind of attachment the line is
//!   stop_reason, request_id
//!   input_tokens, output_tokens, cache_read_tokens,
//!   cache_creation_tokens
//!   permission_source   who decided on an action: a rule (`config`) or
//!                       the user
//!   permission_decision `accept` or `reject`
//!   tool_denial_kind    why an action was refused, where it was
//!   permission_mode
//!   title, last_prompt, pr_url
//!                       from the lines that hold a session's title, its
//!                       last request and a pull request it opened
//!   api_error           the error, on a line that is one
//!   raw                 the line as stored, for a kind other than `user`,
//!                       `assistant` and `system`. Nothing else is picked
//!                       out of such a line but what is named above for
//!                       its kind. Some hold a copy of the conversation as
//!                       it was sent to the model: reading those as turns
//!                       would count every call twice
//!
//! `claude_code_sessions`: one entry for each transcript.
//!   project_folder
//!   session_id          the session its lines name. A helper's lines name
//!                       the session that started it, so this joins a
//!                       helper to its session and both to their lines
//!   file_id             the file's name
//!   is_helper, agent_id true and the helper's ID for a helper's
//!                       transcript
//!   cwds, git_branches, versions, entrypoints, models
//!   first_time, last_time
//!   lines
//!   user_prompts        lines a person typed: requests, commands, and
//!                       pictures sent with no words
//!   queued_prompts      requests typed while the program was busy. They
//!                       are counted apart because some are written again
//!                       as a line of the user's when taken up, and
//!                       nothing in the file says which
//!   written_as_user     lines the program wrote as the user, other than
//!                       what tools gave back
//!   assistant_messages  replies, each counted once
//!   assistant_lines     the lines those replies are written in
//!   tool_calls, commands_requested, files_named
//!                       from the conversation's own lines. A command is
//!                       counted when the assistant asks to run it,
//!                       whether or not it was allowed to: one the user
//!                       refused is among them
//!   input_tokens, output_tokens
//!                       each reply's, counted once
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
//!   item_type           for a newer Codex, which keeps a request or a
//!                       reply inside an item: `UserMessage`,
//!                       `AgentMessage`, `Reasoning`
//!   session_id          from the line that begins the file
//!   session_file_id     the file's name, which holds when the session
//!                       began and its ID
//!   archived            true for a file in `archived_sessions`, where
//!                       Codex moves the file of a session the person
//!                       archives
//!   turn_id, call_id
//!   role, text          a message's; for the model's reasoning, the
//!                       summary of it
//!   injected            on a message written as the user: true where
//!                       Codex wrote it (the machine's state, its own
//!                       instructions, a helper's report), false where it
//!                       did not
//!   name, arguments, output
//!                       a tool called, what it was given and what came
//!                       back
//!   command             the command: on the event that says one ended,
//!                       and on the call to the tool, from what the tool
//!                       was given
//!   exit_code           on the event, and on what came back from a tool
//!                       where that states one. An older Codex writes no
//!                       event when a command ends
//!   command_source      what ran the command, as the event says
//!   cwd, status, stdout, stderr, duration_ms
//!   changes             the files a patch changed: `path`, `type` and
//!                       `unified_diff`
//!   success             whether a patch applied
//!   model, cli_version, originator
//!                       `originator` says how Codex was started:
//!                       `codex-tui` in a terminal, `codex_vscode` in VS
//!                       Code
//!   session_source, parent_session_id, agent_role
//!                       on the line that begins the file: where the
//!                       session came from, and for a helper (`subagent`)
//!                       the session that started it and the part it was
//!                       given
//!   git_branch, git_commit, git_repository
//!   approval_policy
//!   thread_name
//!   encrypted           true where the line's content is stored
//!                       encrypted, as the model's reasoning is
//!   raw                 the line as stored, for a kind not known here or
//!                       whose shape is new
//!
//! `codex_sessions`: one entry for each session file.
//!   session_id, session_file_id, archived
//!   is_helper, parent_session_id, agent_role
//!   cwds, cli_versions, originators, models
//!   git_branch, git_commit, git_repository
//!   first_time, last_time
//!   lines
//!   user_messages, agent_messages
//!                       requests and replies, counted from the events
//!                       that record them or, in a file that has none,
//!                       from the items. A helper has none: what it was
//!                       asked came from the session that started it and
//!                       not from a person, and is counted in
//!                       written_as_user
//!   written_as_user     messages Codex wrote as the user
//!   tool_calls
//!   commands_requested  calls to the tools that run a command which
//!                       carry one, whether or not it then ran
//!   commands_run, commands_failed
//!                       commands the file records as having run to an
//!                       end, and those of them that ended with an exit
//!                       code other than 0: from the events that say a
//!                       command ended, the items that record each
//!                       command run, and the calls whose answer states
//!                       an exit code. A command written in more than
//!                       one of these ways is counted once, by the id of
//!                       its call. A call that was refused, or never
//!                       answered, is requested and not run
//!   patches_applied, thread_name
//!   records             how many lines there are of each kind
//!
//! `codex_history`: each request typed, from `.codex\history.jsonl`.
//!   line, timestamp, session_id, text
//!
//! `ai_tool_credentials`: the files these tools keep their sign-in in,
//! each given whole.
//!   tool                `claude_code`, `codex`, `ollama` or `gemini`
//!   size, created, modified, accessed, changed, sha256
//!   is_text, text       what the file holds, where it is text

use std::collections::{BTreeMap, HashMap, HashSet};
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
pub(crate) type EachLine<'a> =
    dyn FnMut(u64, Result<Value, String>, &str) -> Result<(), ParseError> + 'a;

pub(crate) fn put(entry: &mut Entry, field: &str, value: Value) {
    entry.insert(field.to_string(), value);
}

pub(crate) fn blank(source: &SourceFile, fields: &[&str]) -> Entry {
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
/// One with an offset from UTC (`+05:00`, `+0500`, `+05`) is moved by it.
///
/// A time that does not say what zone it is in is no time here: it is the
/// clock of whatever wrote it, which is usually the machine's own and
/// hours from UTC. To give it as UTC would be to give a wrong time that
/// looks like a right one. What reads such a time gives it as written.
pub(crate) fn written_time(text: &str) -> Option<i64> {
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
        "" => return None,
        "Z" | "z" => 0,
        zone => {
            let sign = match zone.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            // Hours, or hours and minutes with or without a colon between.
            let written = &zone[1..];
            let digits: String = written.chars().filter(char::is_ascii_digit).collect();
            let shaped = matches!(
                (written.len(), digits.len(), written.as_bytes().get(2)),
                (2, 2, _) | (4, 4, _) | (5, 4, Some(b':'))
            );
            if !shaped {
                return None;
            }
            let hours = digits[..2].parse::<i64>().ok()?;
            let minutes = digits
                .get(2..4)
                .map_or(Some(0), |m| m.parse::<i64>().ok())?;
            if hours > 14 || minutes > 59 {
                return None;
            }
            sign * (hours * 60 + minutes)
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

/// A time a line holds as text or as a count. The unit of a count is
/// told from its size, and one written with a fraction keeps it.
pub(crate) fn time_of(value: &Value) -> Option<i64> {
    match value {
        Value::String(text) => written_time(text),
        Value::Number(number) => match number.as_i64() {
            Some(count) => crate::epoch::guessed(count),
            None => crate::epoch::guessed_number(number.as_f64()?),
        },
        _ => None,
    }
}

fn text_of(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string)
}

/// Gives each line of a file of JSON lines to `each`, with its number
/// from 1: the line read as JSON, or why it could not be. Empty lines are
/// passed over. What `each` returns as an error ends the reading.
pub(crate) fn each_line(source: &SourceFile, each: &mut EachLine<'_>) -> Result<(), ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let opened = source.open().map_err(io)?;
    // A file a tool has compressed (`.jsonl.zst`) is read as the lines it
    // holds. One that cannot be unpacked is told as a line that could
    // not be read, with the lines before it.
    let packed = source.original_path.to_ascii_lowercase().ends_with(".zst");
    let mut reader: Box<dyn BufRead + '_> = if packed {
        match ruzstd::decoding::StreamingDecoder::new(opened) {
            Ok(decoder) => Box::new(BufReader::new(decoder)),
            Err(e) => return each(0, Err(format!("could not be unpacked: {e}")), ""),
        }
    } else {
        Box::new(BufReader::new(opened))
    };
    let mut bytes = Vec::new();
    let mut number = 0u64;
    loop {
        bytes.clear();
        match reader.read_until(b'\n', &mut bytes) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(e) if packed => {
                return each(number + 1, Err(format!("could not be unpacked: {e}")), "");
            }
            Err(e) => return Err(io(e)),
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
pub(crate) fn project_folder(path: &str) -> Option<&str> {
    let mut parts = path.split(['\\', '/']);
    parts.find(|part| part.eq_ignore_ascii_case("projects"))?;
    let folder = parts.next()?;
    // The file itself, where it is straight under `projects`.
    parts.next().map(|_| folder)
}

pub(crate) fn file_stem(path: &str) -> Option<&str> {
    let name = path.rsplit(['\\', '/']).next()?;
    Some(name.rsplit_once('.').map_or(name, |(stem, _)| stem))
}

/// A Codex session file's name without `.jsonl`, or `.jsonl.zst` where
/// Codex has compressed it.
fn codex_file_id(path: &str) -> Option<&str> {
    let name = path.rsplit(['\\', '/']).next()?;
    let lower = name.to_ascii_lowercase();
    let cut = [".jsonl.zst", ".jsonl"]
        .iter()
        .find(|end| lower.ends_with(*end))
        .map_or(0, |end| end.len());
    if cut == 0 {
        return file_stem(path);
    }
    name.get(..name.len() - cut)
}

/// Whether a Codex session file is one the person archived: Codex moves
/// such a file out of `sessions` into `archived_sessions` beside it.
fn codex_archived(path: &str) -> bool {
    path.split(['\\', '/'])
        .rev()
        .skip(1)
        .any(|folder| folder.eq_ignore_ascii_case("archived_sessions"))
}

/// Adds a value to a list of the distinct ones seen, in the order seen.
fn note(seen: &mut Vec<String>, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        if !seen.iter().any(|known| known == value) {
            seen.push(value.to_string());
        }
    }
}

const CLAUDE_MESSAGE_FIELDS: [&str; 48] = [
    "source",
    "username",
    "user_sid",
    "project_folder",
    "line",
    "record",
    "subtype",
    "speaker",
    "timestamp",
    "session_id",
    "uuid",
    "parent_uuid",
    "is_sidechain",
    "agent_id",
    "is_meta",
    "is_compact_summary",
    "origin_kind",
    "cwd",
    "git_branch",
    "version",
    "entrypoint",
    "role",
    "model",
    "message_id",
    "text",
    "thinking",
    "tool_calls",
    "commands",
    "file_paths",
    "tool_results",
    "other_paths",
    "attachment_type",
    "stop_reason",
    "request_id",
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_creation_tokens",
    "permission_source",
    "permission_decision",
    "tool_denial_kind",
    "permission_mode",
    "title",
    "last_prompt",
    "pr_url",
    "api_error",
    "raw",
    "error",
];

/// What a line of a Claude Code transcript says, picked out of it.
#[derive(Default)]
struct ClaudeLine {
    record: Option<String>,
    /// Who the line is from: see the module's account of `speaker`.
    speaker: Option<&'static str>,
    role: Option<String>,
    model: Option<String>,
    message_id: Option<String>,
    text: Option<String>,
    thinking: Option<String>,
    tool_calls: Vec<Value>,
    commands: Vec<String>,
    file_paths: Vec<String>,
    tool_results: Vec<Value>,
    other_paths: Vec<String>,
    attachment_type: Option<String>,
    /// The time a line of a kind that keeps its time inside itself has.
    inner_time: Option<i64>,
}

/// The text parts of a list of content joined, or text as it is.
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

/// The kinds of thing a tool's result holds, where it is a list of them:
/// `text`, `image`, `tool_reference`.
fn content_types(content: &Value) -> Vec<String> {
    let mut kinds = Vec::new();
    for part in content.as_array().into_iter().flatten() {
        note(&mut kinds, part.get("type").and_then(Value::as_str));
    }
    kinds
}

/// The tags Claude Code wraps its own output in when it puts that output
/// into the conversation as if the user had said it.
const HARNESS_TAGS: [&str; 9] = [
    "task-notification",
    "local-command-stdout",
    "local-command-stderr",
    "local-command-caveat",
    "system-reminder",
    "bash-stdout",
    "bash-stderr",
    "bash-input",
    "user-prompt-submit-hook",
];

/// The tag text begins with, if it begins with one: `<name>` or `<name `.
fn lead_tag(text: &str) -> Option<&str> {
    let rest = text.trim_start().strip_prefix('<')?;
    let end = rest.find(|c: char| !(c.is_ascii_alphabetic() || c == '-' || c == '_'))?;
    (end > 0 && matches!(rest.as_bytes()[end], b'>' | b' ')).then(|| &rest[..end])
}

/// True for words a person typed: not Claude Code's own output put into
/// the conversation, and not one of its notices.
fn typed(text: Option<&str>, origin: Option<&str>) -> bool {
    origin.is_none_or(|kind| kind == "human")
        && text
            .and_then(lead_tag)
            .is_none_or(|tag| !HARNESS_TAGS.contains(&tag))
}

/// What Claude Code writes as the user, and nothing else on the line, when
/// a person stops a request. It carries no tag and none of the marks of a
/// line a program wrote, so it is known by its words.
const INTERRUPTIONS: [&str; 2] = [
    "[Request interrupted by user]",
    "[Request interrupted by user for tool use]",
];

/// Who a `user` or `assistant` line is from. Claude Code writes much into
/// the conversation as the user that no person typed: what a tool gave
/// back, its own notices, a summary of what was said before, and the task
/// a session hands to a helper.
fn speaker(
    line: &Value,
    in_helper_file: bool,
    blocks: &[Value],
    first_text: Option<&str>,
) -> Option<&'static str> {
    let flag = |name: &str| line.get(name).and_then(Value::as_bool) == Some(true);
    let helper = in_helper_file || flag("isSidechain");
    match line.get("type").and_then(Value::as_str)? {
        "assistant" if flag("isApiErrorMessage") => Some("api_error"),
        "assistant" if helper => Some("assistant_helper"),
        "assistant" => Some("assistant"),
        "user" => {
            let kind_of = |block: &Value| {
                block
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            let origin = line
                .get("origin")
                .and_then(|origin| origin.get("kind"))
                .and_then(Value::as_str);
            Some(
                if blocks
                    .iter()
                    .any(|block| kind_of(block).as_deref() == Some("tool_result"))
                {
                    "tool_result"
                } else if flag("isCompactSummary") {
                    "compact_summary"
                } else if helper && flag("isMeta") {
                    "helper_notice"
                } else if helper {
                    "helper_task"
                } else if flag("isMeta") {
                    "notice"
                } else if origin.is_some_and(|kind| kind != "human") {
                    "notification"
                } else if first_text.is_some_and(|text| INTERRUPTIONS.contains(&text.trim())) {
                    "interruption"
                } else if !typed(first_text, origin) {
                    "program_output"
                } else if matches!(
                    first_text.and_then(lead_tag),
                    Some("command-name" | "command-message")
                ) {
                    "slash_command"
                } else if blocks.is_empty() && first_text.is_none() {
                    "empty"
                } else if first_text.is_none() {
                    "human_attachment"
                } else {
                    "human"
                },
            )
        }
        _ => None,
    }
}

/// True for the speakers that are a person.
fn is_person(speaker: Option<&str>) -> bool {
    matches!(
        speaker,
        Some("human" | "slash_command" | "human_attachment" | "queued_human")
    )
}

fn claude_line(line: &Value, in_helper_file: bool) -> ClaudeLine {
    let mut found = ClaudeLine {
        record: line.get("type").and_then(text_of),
        ..Default::default()
    };
    match found.record.as_deref() {
        Some("user" | "assistant" | "system") => {}
        // What Claude Code attached to the conversation. One kind is a
        // request typed while it was busy, which is in no `user` line.
        Some("attachment") => {
            let nothing = Value::Null;
            let attached = line.get("attachment").unwrap_or(&nothing);
            let kind = attached.get("type").and_then(Value::as_str);
            found.attachment_type = kind.map(str::to_string);
            note(
                &mut found.other_paths,
                attached.get("filename").and_then(Value::as_str),
            );
            if kind == Some("queued_command") {
                found.inner_time = attached.get("timestamp").and_then(time_of);
                found.text = attached.get("prompt").and_then(result_text);
                let origin = attached
                    .get("origin")
                    .and_then(|origin| origin.get("kind"))
                    .and_then(Value::as_str);
                let mode = attached.get("commandMode").and_then(Value::as_str);
                if typed(found.text.as_deref(), origin) && mode.is_none_or(|mode| mode == "prompt")
                {
                    found.speaker = Some("queued_human");
                }
            }
            return found;
        }
        // A copy Claude Code kept of a file before changing it.
        Some("file-history-delta") => {
            note(
                &mut found.other_paths,
                line.get("trackingPath").and_then(Value::as_str),
            );
            return found;
        }
        Some("file-history-snapshot") => {
            found.inner_time = line
                .get("snapshot")
                .and_then(|snapshot| snapshot.get("timestamp"))
                .and_then(time_of);
            return found;
        }
        // Every other kind is the program's own record, and some hold a
        // copy of the conversation as it was sent: none is a turn of it.
        _ => return found,
    }
    let nothing = Value::Null;
    let message = line.get("message").unwrap_or(&nothing);
    found.role = message.get("role").and_then(text_of);
    found.model = message.get("model").and_then(text_of);
    found.message_id = message.get("id").and_then(text_of);
    let (mut texts, mut thoughts) = (Vec::new(), Vec::new());
    let blocks: Vec<Value> = match message.get("content") {
        Some(Value::String(text)) => {
            texts.push(text.clone());
            Vec::new()
        }
        Some(Value::Array(blocks)) => blocks.clone(),
        _ => Vec::new(),
    };
    for block in &blocks {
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
            Some("tool_result") => {
                let content = block.get("content").unwrap_or(&nothing);
                found.tool_results.push(json!({
                    "tool_use_id": block.get("tool_use_id"),
                    "is_error": block.get("is_error").and_then(Value::as_bool),
                    "text": result_text(content),
                    "content_types": content_types(content),
                }));
            }
            _ => {}
        }
    }
    let first = texts.first().cloned();
    // A message whose content is text outright has no blocks, and is not
    // empty for that.
    let counted: Vec<Value> = if blocks.is_empty() && first.is_some() {
        vec![json!({"type": "text"})]
    } else {
        blocks
    };
    found.speaker = speaker(line, in_helper_file, &counted, first.as_deref());
    found.text = (!texts.is_empty()).then(|| texts.join("\n"));
    found.thinking = (!thoughts.is_empty()).then(|| thoughts.join("\n"));
    found
}

/// True for a transcript of a helper a session started, which Claude Code
/// keeps in a folder of its own under the session's.
fn helper_file(path: &str) -> bool {
    path.split(['\\', '/'])
        .any(|part| part.eq_ignore_ascii_case("subagents"))
}

/// The lines of transcripts in Claude Code's form. Claude Desktop keeps
/// its agent sessions in the same form, with small differences that
/// `desktop` allows for.
pub struct ClaudeCodeMessages {
    pub id: &'static str,
    pub desktop: bool,
}

/// A line of Claude Desktop's record of a session, made to read as a
/// line of Claude Code's: its time and its session are under other names
/// (`_audit_timestamp`, `session_id`), and are copied to the usual ones
/// where those are not there. Nothing is taken away.
fn as_claude_code(mut line: Value) -> Value {
    if let Some(held) = line.as_object_mut() {
        for (usual, other) in [
            ("timestamp", "_audit_timestamp"),
            ("sessionId", "session_id"),
        ] {
            if !held.contains_key(usual) {
                if let Some(value) = held.get(other).cloned() {
                    held.insert(usual.to_string(), value);
                }
            }
        }
    }
    line
}

/// Who a line of Claude Desktop's record is from, where the app marks
/// what Claude Code's rules would take for a request a person typed. The
/// app writes each request twice, the second time marked as a replay; it
/// writes what a helper was asked as a request that names the call that
/// started the helper; and it marks requests it made up itself.
fn desktop_speaker(line: &Value, speaker: Option<&'static str>) -> Option<&'static str> {
    if line.get("type").and_then(Value::as_str) != Some("user") || !is_person(speaker) {
        return speaker;
    }
    let flag = |name: &str| line.get(name).and_then(Value::as_bool) == Some(true);
    if flag("isReplay") {
        Some("replay")
    } else if line.get("parent_tool_use_id").is_some_and(Value::is_string) {
        Some("helper_task")
    } else if flag("isSynthetic") {
        Some("notice")
    } else {
        speaker
    }
}

impl Parser for ClaudeCodeMessages {
    fn artifact_id(&self) -> &'static str {
        self.id
    }

    fn platforms(&self) -> &'static [Platform] {
        // Claude Code runs on Linux too; the desktop app, whose
        // conversations this also reads, does not.
        if self.id.starts_with("claude_code") {
            &[Platform::Windows, Platform::Macos, Platform::Linux]
        } else {
            &[Platform::Windows, Platform::Macos]
        }
    }

    fn fields(&self) -> &'static [&'static str] {
        &CLAUDE_MESSAGE_FIELDS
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
            let folder = project_folder(&source.original_path).map(str::to_string);
            let helper = helper_file(&source.original_path);
            each_line(source, &mut |number, read, stored| {
                let mut entry = blank(source, &CLAUDE_MESSAGE_FIELDS);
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
                let line = if self.desktop {
                    as_claude_code(line)
                } else {
                    line
                };
                let mut found = claude_line(&line, helper);
                if self.desktop {
                    found.speaker = desktop_speaker(&line, found.speaker);
                }
                let of = |name: &str| line.get(name).and_then(text_of);
                let flag = |name: &str| line.get(name).and_then(Value::as_bool);
                let conversation = matches!(
                    found.record.as_deref(),
                    Some("user" | "assistant" | "system")
                );
                put(&mut entry, "record", json!(found.record));
                put(&mut entry, "subtype", json!(of("subtype")));
                put(&mut entry, "speaker", json!(found.speaker));
                put(
                    &mut entry,
                    "timestamp",
                    json!(line.get("timestamp").and_then(time_of).or(found.inner_time)),
                );
                put(&mut entry, "session_id", json!(of("sessionId")));
                put(&mut entry, "uuid", json!(of("uuid")));
                put(&mut entry, "parent_uuid", json!(of("parentUuid")));
                put(&mut entry, "is_sidechain", json!(flag("isSidechain")));
                put(&mut entry, "agent_id", json!(of("agentId")));
                put(&mut entry, "is_meta", json!(flag("isMeta")));
                put(
                    &mut entry,
                    "is_compact_summary",
                    json!(flag("isCompactSummary")),
                );
                put(
                    &mut entry,
                    "origin_kind",
                    json!(line
                        .get("origin")
                        .and_then(|origin| origin.get("kind"))
                        .and_then(text_of)),
                );
                put(&mut entry, "cwd", json!(of("cwd")));
                put(&mut entry, "git_branch", json!(of("gitBranch")));
                put(&mut entry, "version", json!(of("version")));
                put(&mut entry, "entrypoint", json!(of("entrypoint")));
                put(&mut entry, "role", json!(found.role));
                put(&mut entry, "model", json!(found.model));
                put(&mut entry, "message_id", json!(found.message_id));
                // A system line keeps its words beside the message.
                let beside = if conversation { of("content") } else { None };
                put(&mut entry, "text", json!(found.text.or(beside)));
                put(&mut entry, "thinking", json!(found.thinking));
                put(&mut entry, "tool_calls", json!(found.tool_calls));
                put(&mut entry, "commands", json!(found.commands));
                put(&mut entry, "file_paths", json!(found.file_paths));
                put(&mut entry, "tool_results", json!(found.tool_results));
                put(&mut entry, "other_paths", json!(found.other_paths));
                put(&mut entry, "attachment_type", json!(found.attachment_type));
                let message = line.get("message").filter(|_| conversation);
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
                let decided = line.get("permissionDecision");
                let of_decision = |name: &str| decided.and_then(|d| d.get(name)).and_then(text_of);
                put(
                    &mut entry,
                    "permission_source",
                    json!(of_decision("source")),
                );
                put(
                    &mut entry,
                    "permission_decision",
                    json!(of_decision("decision")),
                );
                put(&mut entry, "tool_denial_kind", json!(of("toolDenialKind")));
                put(&mut entry, "permission_mode", json!(of("permissionMode")));
                put(&mut entry, "title", json!(of("aiTitle")));
                put(&mut entry, "last_prompt", json!(of("lastPrompt")));
                put(&mut entry, "pr_url", json!(of("prUrl")));
                put(
                    &mut entry,
                    "api_error",
                    json!(of("error").filter(|_| flag("isApiErrorMessage") == Some(true))),
                );
                // Claude Desktop's system lines hold what no field here
                // has a name for (a permission asked and given, the
                // outcome of a run), so they are given whole as well.
                let whole = self.desktop && found.record.as_deref() == Some("system");
                if !conversation || whole {
                    put(&mut entry, "raw", json!(stored));
                }
                sink(Value::Object(entry))
            })?;
        }
        Ok(json!({ "entries": count }))
    }
}

pub struct ClaudeCodeSessions {
    pub id: &'static str,
    pub desktop: bool,
}

const CLAUDE_SESSION_FIELDS: [&str; 32] = [
    "source",
    "username",
    "user_sid",
    "project_folder",
    "session_id",
    "file_id",
    "is_helper",
    "agent_id",
    "cwds",
    "git_branches",
    "versions",
    "entrypoints",
    "models",
    "first_time",
    "last_time",
    "lines",
    "user_prompts",
    "queued_prompts",
    "written_as_user",
    "assistant_messages",
    "assistant_lines",
    "tool_calls",
    "commands_requested",
    "files_named",
    "input_tokens",
    "output_tokens",
    "title",
    "last_prompt",
    "pr_urls",
    "total_cost_usd",
    "records",
    "error",
];

impl Parser for ClaudeCodeSessions {
    fn artifact_id(&self) -> &'static str {
        self.id
    }

    fn platforms(&self) -> &'static [Platform] {
        // Claude Code runs on Linux too; the desktop app, whose
        // conversations this also reads, does not.
        if self.id.starts_with("claude_code") {
            &[Platform::Windows, Platform::Macos, Platform::Linux]
        } else {
            &[Platform::Windows, Platform::Macos]
        }
    }

    fn fields(&self) -> &'static [&'static str] {
        &CLAUDE_SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let helper = helper_file(&source.original_path);
            let (mut cwds, mut branches, mut versions) = (Vec::new(), Vec::new(), Vec::new());
            let (mut entrypoints, mut models, mut prs) = (Vec::new(), Vec::new(), Vec::new());
            let (mut files, mut sessions, mut agents) = (Vec::new(), Vec::new(), Vec::new());
            let mut records: BTreeMap<String, u64> = BTreeMap::new();
            // A reply is written a line to each of its parts, and each
            // line repeats what the whole reply used.
            let mut replies: HashSet<String> = HashSet::new();
            let (mut first, mut last) = (None::<i64>, None::<i64>);
            let (mut lines, mut prompts, mut queued, mut as_user) = (0u64, 0u64, 0u64, 0u64);
            let (mut reply_lines, mut calls, mut commands) = (0u64, 0u64, 0u64);
            let (mut tokens_in, mut tokens_out) = (0i64, 0i64);
            let (mut title, mut last_prompt, mut cost) = (None, None, None);
            let mut unread = 0u64;
            each_line(source, &mut |_, read, _| {
                lines += 1;
                let Ok(line) = read else {
                    unread += 1;
                    return Ok(());
                };
                let line = if self.desktop {
                    as_claude_code(line)
                } else {
                    line
                };
                let of = |name: &str| line.get(name).and_then(Value::as_str);
                let mut found = claude_line(&line, helper);
                if self.desktop {
                    found.speaker = desktop_speaker(&line, found.speaker);
                }
                *records
                    .entry(found.record.clone().unwrap_or_else(|| "(none)".into()))
                    .or_default() += 1;
                note(&mut sessions, of("sessionId"));
                note(&mut agents, of("agentId"));
                note(&mut cwds, of("cwd"));
                note(&mut branches, of("gitBranch"));
                note(&mut versions, of("version"));
                note(&mut entrypoints, of("entrypoint"));
                note(&mut models, found.model.as_deref());
                note(&mut prs, of("prUrl"));
                if let Some(time) = line.get("timestamp").and_then(time_of).or(found.inner_time) {
                    first = Some(first.map_or(time, |known| known.min(time)));
                    last = Some(last.map_or(time, |known| known.max(time)));
                }
                match (found.record.as_deref(), found.speaker) {
                    (_, Some("queued_human")) => queued += 1,
                    (Some("user"), speaker) if is_person(speaker) => prompts += 1,
                    (Some("user"), Some("tool_result")) => {}
                    (Some("user"), _) => as_user += 1,
                    (Some("assistant"), Some("api_error")) => {}
                    (Some("assistant"), _) => {
                        reply_lines += 1;
                        let id = of("requestId")
                            .map(str::to_string)
                            .or_else(|| found.message_id.clone())
                            .unwrap_or_else(|| format!("line {lines}"));
                        if replies.insert(id) {
                            let usage = line.get("message").and_then(|m| m.get("usage"));
                            let used = |name: &str| {
                                usage
                                    .and_then(|u| u.get(name))
                                    .and_then(Value::as_i64)
                                    .unwrap_or(0)
                            };
                            tokens_in += used("input_tokens");
                            tokens_out += used("output_tokens");
                        }
                    }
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
            // The session its lines name. A helper's lines name the
            // session that started it, which is what joins the two.
            put(&mut entry, "session_id", json!(sessions.first()));
            put(
                &mut entry,
                "file_id",
                json!(file_stem(&source.original_path)),
            );
            put(&mut entry, "is_helper", json!(helper));
            put(&mut entry, "agent_id", json!(agents.first()));
            put(&mut entry, "cwds", json!(cwds));
            put(&mut entry, "git_branches", json!(branches));
            put(&mut entry, "versions", json!(versions));
            put(&mut entry, "entrypoints", json!(entrypoints));
            put(&mut entry, "models", json!(models));
            put(&mut entry, "first_time", json!(first));
            put(&mut entry, "last_time", json!(last));
            put(&mut entry, "lines", json!(lines));
            // A request typed while the program was busy is counted apart:
            // some are written a second time as a line of the user's
            // when they are taken up, and nothing in the file says which.
            put(&mut entry, "user_prompts", json!(prompts));
            put(&mut entry, "queued_prompts", json!(queued));
            put(&mut entry, "written_as_user", json!(as_user));
            put(&mut entry, "assistant_messages", json!(replies.len()));
            put(&mut entry, "assistant_lines", json!(reply_lines));
            put(&mut entry, "tool_calls", json!(calls));
            put(&mut entry, "commands_requested", json!(commands));
            put(&mut entry, "files_named", json!(files.len()));
            put(&mut entry, "input_tokens", json!(tokens_in));
            put(&mut entry, "output_tokens", json!(tokens_out));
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
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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

const CODEX_EVENT_FIELDS: [&str; 43] = [
    "source",
    "username",
    "user_sid",
    "line",
    "timestamp",
    "record",
    "kind",
    "item_type",
    "session_id",
    "turn_id",
    "call_id",
    "role",
    "injected",
    "text",
    "name",
    "arguments",
    "output",
    "command",
    "command_source",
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
    "parent_session_id",
    "git_branch",
    "git_commit",
    "git_repository",
    "approval_policy",
    "thread_name",
    "encrypted",
    "agent_role",
    "session_file_id",
    "archived",
    "raw",
    "error",
];

/// The kinds of line whose content is picked out here. Any other is given
/// as it is stored, and so is a kind that Codex has changed the shape of
/// from one version to the next.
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

/// The text parts of a list joined.
fn joined_text(parts: Option<&Value>) -> Option<String> {
    let texts: Vec<&str> = parts?
        .as_array()?
        .iter()
        .filter_map(|part| {
            part.get("text")
                .and_then(Value::as_str)
                .or_else(|| part.as_str())
        })
        .collect();
    (!texts.is_empty()).then(|| texts.join("\n"))
}

/// The words of a Codex line: a message's text parts joined, the summary
/// of the model's reasoning, or the text an event carries. A newer Codex
/// keeps a message inside an `item`.
fn codex_text(payload: &Value) -> Option<String> {
    let item = payload.get("item");
    joined_text(payload.get("content"))
        .or_else(|| joined_text(item.and_then(|item| item.get("content"))))
        .or_else(|| joined_text(payload.get("summary")))
        .or_else(|| joined_text(item.and_then(|item| item.get("summary_text"))))
        .or_else(|| {
            ["message", "last_agent_message"]
                .iter()
                .find_map(|name| payload.get(name).and_then(text_of))
        })
}

/// The tags Codex wraps what it writes into the conversation as the user:
/// the machine's state, its own instructions, a helper's report.
const CODEX_INJECTED: [&str; 6] = [
    "environment_context",
    "subagent_notification",
    "user_instructions",
    "turn_aborted",
    "user_shell_command",
    "INSTRUCTIONS",
];

/// The tools of Codex that run a command.
const CODEX_SHELLS: [&str; 5] = [
    "shell_command",
    "shell",
    "exec_command",
    "local_shell",
    "container.exec",
];

/// The command a call to a tool was given, from the arguments Codex
/// stores as JSON in text: a list of words, or one line. Most tools name
/// it `command`, and `exec_command` names it `cmd`.
fn codex_command(arguments: Option<&str>) -> Option<Value> {
    let given: Value = serde_json::from_str(arguments?).ok()?;
    match given.get("command").or_else(|| given.get("cmd"))? {
        Value::Array(words) => Some(json!(words)),
        Value::String(line) => Some(json!([line])),
        _ => None,
    }
}

/// The command of a `local_shell_call`, the form an older Codex wrote a
/// call to its shell in: a list of words under `action`.
fn codex_local_command(payload: &Value) -> Option<Value> {
    payload
        .get("action")?
        .get("command")
        .filter(|command| command.is_array())
        .cloned()
}

/// The lines `exec_command` and `write_stdin` put in front of a
/// command's output: which piece it is, how long it took, how the
/// process ended or the number it still runs under, then `Output:`.
fn codex_exec_header(output: &str) -> impl Iterator<Item = &str> {
    let known = output.starts_with("Chunk ID:") || output.starts_with("Wall time:");
    output
        .lines()
        .take(if known { 8 } else { 0 })
        .map(str::trim_end)
        .take_while(|line| *line != "Output:")
}

/// The number a command still running was given, from the answer of the
/// call that started it.
fn codex_running(output: Option<&str>) -> Option<&str> {
    codex_exec_header(output?.trim_start())
        .find_map(|line| line.strip_prefix("Process running with session ID "))
        .map(str::trim)
}

/// The number at the start of a text, with a sign or without.
fn leading_number(text: &str) -> Option<i64> {
    let end = text
        .char_indices()
        .find(|(at, c)| !(c.is_ascii_digit() || (*at == 0 && *c == '-')))
        .map_or(text.len(), |(at, _)| at);
    text[..end].parse().ok()
}

/// The exit code a tool's output states: at its start, as `Exit code: 1`;
/// inside it where the output is JSON; or, from `exec_command` and
/// `write_stdin`, as `Process exited with code 1` in the lines put in
/// front of the output.
fn codex_exit_code(output: Option<&str>) -> Option<i64> {
    let output = output?.trim_start();
    if let Some(rest) = output.strip_prefix("Exit code:") {
        return leading_number(rest.trim_start());
    }
    if output.starts_with('{') {
        let read: Value = serde_json::from_str(output).ok()?;
        return read.get("metadata")?.get("exit_code")?.as_i64();
    }
    codex_exec_header(output)
        .find_map(|line| line.strip_prefix("Process exited with code "))
        .and_then(leading_number)
}

/// The commands a session file records as having run to an end. One
/// command can be written three times over: as an event when it ends, as
/// an item, and as the answer to the call that asked for it. All three
/// carry the id of that call, so a command is counted once however many
/// of them a file holds, and a file that holds events for some of its
/// commands and only answers for the rest loses none.
#[derive(Default)]
struct CodexRan {
    /// The exit code of each, where one is stated, by the id of the call.
    by_call: HashMap<String, Option<i64>>,
    /// Those recorded with no id, and those of them that failed.
    unnamed: u64,
    unnamed_badly: u64,
}

impl CodexRan {
    fn note(&mut self, call: Option<&str>, code: Option<i64>) {
        match call {
            Some(call) => {
                let known = self.by_call.entry(call.to_string()).or_insert(code);
                *known = known.or(code);
            }
            None => {
                self.unnamed += 1;
                self.unnamed_badly += u64::from(code.is_some_and(|code| code != 0));
            }
        }
    }

    fn count(&self) -> u64 {
        self.by_call.len() as u64 + self.unnamed
    }

    fn failed(&self) -> u64 {
        let badly = |code: &&Option<i64>| code.is_some_and(|code| code != 0);
        self.by_call.values().filter(badly).count() as u64 + self.unnamed_badly
    }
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
    seconds.checked_mul(1000)?.checked_add(nanos / 1_000_000)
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

/// What the line that begins a session says of where it came from: how it
/// was started, and for a helper, the session that started it and the
/// part it was given.
struct CodexOrigin {
    source: Option<String>,
    parent: Option<String>,
    role: Option<String>,
}

fn codex_origin(payload: &Value) -> CodexOrigin {
    match payload.get("source") {
        Some(Value::String(source)) => CodexOrigin {
            source: Some(source.clone()),
            parent: None,
            role: None,
        },
        Some(Value::Object(source)) => {
            // A helper's: an object named for what it is.
            let spawn = source
                .get("subagent")
                .and_then(|helper| helper.get("thread_spawn"));
            let of = |name: &str| spawn.and_then(|s| s.get(name)).and_then(text_of);
            CodexOrigin {
                source: source.keys().next().cloned(),
                parent: of("parent_thread_id"),
                role: of("agent_role"),
            }
        }
        _ => CodexOrigin {
            source: None,
            parent: None,
            role: None,
        },
    }
}

pub struct CodexEvents;

impl Parser for CodexEvents {
    fn artifact_id(&self) -> &'static str {
        "codex_events"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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
            let file = codex_file_id(&source.original_path).map(str::to_string);
            let archived = codex_archived(&source.original_path);
            each_line(source, &mut |number, read, stored| {
                let mut entry = blank(source, &CODEX_EVENT_FIELDS);
                put(&mut entry, "line", json!(number));
                put(&mut entry, "session_file_id", json!(file));
                put(&mut entry, "archived", json!(archived));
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
                let begins = record.as_deref() == Some("session_meta");
                if begins && session.is_none() {
                    session = of("id");
                }
                put(
                    &mut entry,
                    "timestamp",
                    json!(line.get("timestamp").and_then(time_of)),
                );
                put(&mut entry, "session_id", json!(session));
                put(&mut entry, "turn_id", json!(of("turn_id")));
                put(&mut entry, "call_id", json!(of("call_id")));
                let role = of("role");
                let text = codex_text(payload);
                // What Codex wrote into the conversation as the user.
                let injected = (kind.as_deref() == Some("message")
                    && role.as_deref() == Some("user"))
                .then(|| {
                    text.as_deref()
                        .and_then(lead_tag)
                        .is_some_and(|tag| CODEX_INJECTED.contains(&tag))
                });
                put(&mut entry, "role", json!(role));
                put(&mut entry, "injected", json!(injected));
                put(&mut entry, "text", json!(text));
                put(
                    &mut entry,
                    "item_type",
                    json!(payload
                        .get("item")
                        .and_then(|item| item.get("type"))
                        .and_then(text_of)),
                );
                put(&mut entry, "name", json!(of("name")));
                // What a tool was given: JSON in text for most, and the
                // text itself for the tools that take text.
                let arguments = of("arguments").or_else(|| of("input"));
                // A newer Codex keeps a command that ran inside an `item`,
                // and what a tool gave back as a list of text parts.
                let item = payload.get("item");
                let of_item = |name: &str| item.and_then(|item| item.get(name));
                let output = of("output")
                    .or_else(|| joined_text(payload.get("output")))
                    .or_else(|| of_item("aggregated_output").and_then(text_of));
                let ran = kind.as_deref() == Some("exec_command_end");
                put(
                    &mut entry,
                    "command",
                    payload
                        .get("command")
                        .filter(|command| command.is_array())
                        .cloned()
                        .or_else(|| codex_command(of("arguments").as_deref()))
                        .or_else(|| codex_local_command(payload))
                        .or_else(|| {
                            of_item("command")
                                .filter(|command| command.is_array())
                                .cloned()
                        })
                        .unwrap_or(Value::Null),
                );
                put(&mut entry, "arguments", json!(arguments));
                put(
                    &mut entry,
                    "exit_code",
                    json!(payload
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .or_else(|| of_item("exit_code").and_then(Value::as_i64))
                        .or_else(|| codex_exit_code(output.as_deref()))),
                );
                put(&mut entry, "output", json!(output));
                put(
                    &mut entry,
                    "command_source",
                    json!(of("source").filter(|_| ran)),
                );
                put(
                    &mut entry,
                    "cwd",
                    json!(of("cwd").or_else(|| of_item("cwd").and_then(text_of))),
                );
                put(
                    &mut entry,
                    "status",
                    json!(of("status").or_else(|| of_item("status").and_then(text_of))),
                );
                put(&mut entry, "stdout", json!(of("stdout")));
                put(&mut entry, "stderr", json!(of("stderr")));
                put(
                    &mut entry,
                    "duration_ms",
                    json!(codex_duration(payload).or_else(|| item.and_then(codex_duration))),
                );
                put(&mut entry, "changes", json!(codex_changes(payload)));
                put(
                    &mut entry,
                    "success",
                    json!(payload.get("success").and_then(Value::as_bool)),
                );
                put(&mut entry, "model", json!(of("model")));
                put(&mut entry, "cli_version", json!(of("cli_version")));
                put(&mut entry, "originator", json!(of("originator")));
                if begins {
                    let origin = codex_origin(payload);
                    put(&mut entry, "session_source", json!(origin.source));
                    put(&mut entry, "parent_session_id", json!(origin.parent));
                    put(&mut entry, "agent_role", json!(origin.role));
                }
                let git = payload.get("git");
                let of_git = |name: &str| git.and_then(|git| git.get(name)).and_then(text_of);
                put(&mut entry, "git_branch", json!(of_git("branch")));
                put(&mut entry, "git_commit", json!(of_git("commit_hash")));
                put(
                    &mut entry,
                    "git_repository",
                    json!(of_git("repository_url")),
                );
                // A word in an older Codex, and in a newer one a set of
                // answers, which is given as it is stored.
                put(
                    &mut entry,
                    "approval_policy",
                    payload
                        .get("approval_policy")
                        .cloned()
                        .unwrap_or(Value::Null),
                );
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

const CODEX_SESSION_FIELDS: [&str; 30] = [
    "source",
    "username",
    "user_sid",
    "session_id",
    "session_file_id",
    "archived",
    "is_helper",
    "parent_session_id",
    "agent_role",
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
    "written_as_user",
    "tool_calls",
    "commands_requested",
    "commands_run",
    "commands_failed",
    "patches_applied",
    "thread_name",
    "records",
    "error",
];

impl Parser for CodexSessions {
    fn artifact_id(&self) -> &'static str {
        "codex_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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
            let (mut lines, mut calls, mut patches, mut unread) = (0u64, 0u64, 0u64, 0u64);
            // A request and a reply are written as an event by one
            // version of Codex and as an item by another.
            let (mut asked, mut asked_items, mut answered, mut answered_items) =
                (0u64, 0u64, 0u64, 0u64);
            let mut as_user = 0u64;
            // A command run is written as an event when it ends by one
            // version, by another as an item, and by all of them as the
            // call to the tool and what came back, which states the exit
            // code. A file can hold more than one of these for the same
            // command, and need not hold the same ones throughout.
            let mut ran = CodexRan::default();
            let mut shell_calls: HashSet<String> = HashSet::new();
            let mut called = 0u64;
            // A command still running when its call was answered: the
            // number it runs under, and the call that started it. A
            // later call to `write_stdin` names the number, and its
            // answer is where the exit code is stated.
            let mut running: HashMap<String, String> = HashMap::new();
            let mut waits: HashMap<String, String> = HashMap::new();
            let (mut session, mut thread) = (None, None);
            let (mut branch, mut commit, mut repository) = (None, None, None);
            let mut origin: Option<CodexOrigin> = None;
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
                        origin = Some(codex_origin(payload));
                    }
                    if let Some(git) = payload.get("git") {
                        let of_git = |name: &str| git.get(name).and_then(text_of);
                        branch = of_git("branch").or(branch.take());
                        commit = of_git("commit_hash").or(commit.take());
                        repository = of_git("repository_url").or(repository.take());
                    }
                }
                let item = payload
                    .get("item")
                    .and_then(|item| item.get("type"))
                    .and_then(Value::as_str);
                match (record, kind) {
                    ("event_msg", Some("user_message")) => asked += 1,
                    ("event_msg", Some("agent_message")) => answered += 1,
                    ("event_msg", Some("item_completed")) => match item {
                        Some("UserMessage") => asked_items += 1,
                        Some("AgentMessage") => answered_items += 1,
                        Some("CommandExecution") => {
                            let of_item = |name: &str| payload.get("item")?.get(name);
                            let text = |name: &str| of_item(name).and_then(Value::as_str);
                            // An item is written for a command that was
                            // refused as well, and for what was typed
                            // into one already running.
                            let not_run = text("status") == Some("declined")
                                || text("source") == Some("unified_exec_interaction");
                            if !not_run {
                                let code = of_item("exit_code").and_then(Value::as_i64);
                                ran.note(text("id"), code);
                            }
                        }
                        _ => {}
                    },
                    ("response_item", Some("message")) if of("role") == Some("user") => {
                        let injected = codex_text(payload)
                            .as_deref()
                            .and_then(lead_tag)
                            .is_some_and(|tag| CODEX_INJECTED.contains(&tag));
                        if injected {
                            as_user += 1;
                        }
                    }
                    ("response_item", Some("function_call" | "custom_tool_call")) => {
                        calls += 1;
                        let shell = of("name").is_some_and(|name| CODEX_SHELLS.contains(&name));
                        if shell && codex_command(of("arguments")).is_some() {
                            called += 1;
                            shell_calls.extend(of("call_id").map(str::to_string));
                        }
                        if of("name") == Some("write_stdin") {
                            let given: Option<Value> =
                                of("arguments").and_then(|given| serde_json::from_str(given).ok());
                            let process = given.as_ref().and_then(|given| given.get("session_id"));
                            let process = match process {
                                Some(Value::String(process)) => Some(process.clone()),
                                Some(Value::Number(process)) => Some(process.to_string()),
                                _ => None,
                            };
                            if let (Some(call), Some(process)) = (of("call_id"), process) {
                                waits.insert(call.to_string(), process);
                            }
                        }
                    }
                    // An older Codex wrote a call to its shell as a
                    // record of its own kind.
                    ("response_item", Some("local_shell_call")) => {
                        calls += 1;
                        if codex_local_command(payload).is_some() {
                            called += 1;
                            shell_calls.extend(of("call_id").or(of("id")).map(str::to_string));
                        }
                    }
                    ("response_item", Some("function_call_output")) => {
                        let call = of("call_id");
                        let output = of("output");
                        // What came back states an exit code only if the
                        // command ran to an end.
                        if let Some(call) = call.filter(|call| shell_calls.contains(*call)) {
                            if let Some(code) = codex_exit_code(output) {
                                ran.note(Some(call), Some(code));
                            } else if let Some(process) = codex_running(output) {
                                running.insert(process.to_string(), call.to_string());
                            }
                        } else if let Some(process) = call.and_then(|call| waits.get(call)) {
                            // The command belongs to the call that
                            // started it, where the file holds that call.
                            if let Some(code) = codex_exit_code(output) {
                                let started = running.get(process).map(String::as_str);
                                ran.note(started.or(call), Some(code));
                            }
                        }
                    }
                    // What was typed into a command already running is
                    // not a command.
                    ("event_msg", Some("exec_command_end"))
                        if of("source") != Some("unified_exec_interaction") =>
                    {
                        let code = payload.get("exit_code").and_then(Value::as_i64);
                        ran.note(of("call_id"), code);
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
            let origin = origin.unwrap_or(CodexOrigin {
                source: None,
                parent: None,
                role: None,
            });
            let mut entry = blank(source, &CODEX_SESSION_FIELDS);
            put(&mut entry, "session_id", json!(session));
            put(
                &mut entry,
                "session_file_id",
                json!(codex_file_id(&source.original_path)),
            );
            put(
                &mut entry,
                "archived",
                json!(codex_archived(&source.original_path)),
            );
            put(&mut entry, "is_helper", json!(origin.parent.is_some()));
            put(&mut entry, "parent_session_id", json!(origin.parent));
            put(&mut entry, "agent_role", json!(origin.role));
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
            let either = |events: u64, items: u64| if events > 0 { events } else { items };
            // What a helper was asked was written by the session that
            // started it, not typed by a person.
            let asked = either(asked, asked_items);
            let (asked, as_user) = match origin.parent {
                Some(_) => (0, as_user + asked),
                None => (asked, as_user),
            };
            put(&mut entry, "user_messages", json!(asked));
            put(
                &mut entry,
                "agent_messages",
                json!(either(answered, answered_items)),
            );
            put(&mut entry, "written_as_user", json!(as_user));
            put(&mut entry, "tool_calls", json!(calls));
            put(&mut entry, "commands_requested", json!(called));
            put(&mut entry, "commands_run", json!(ran.count()));
            put(&mut entry, "commands_failed", json!(ran.failed()));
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
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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

const CREDENTIAL_FIELDS: [&str; 13] = [
    "source", "username", "user_sid", "tool", "size", "created", "modified", "accessed", "changed",
    "sha256", "is_text", "text", "error",
];

impl Parser for AiToolCredentials {
    fn artifact_id(&self) -> &'static str {
        "ai_tool_credentials"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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
            } else if lower.contains("\\.ollama\\") {
                Some("ollama")
            } else if lower.contains("\\.gemini\\") {
                Some("gemini")
            } else if lower.contains("\\claude-data\\")
                || lower.contains("\\roaming\\claude\\")
                || lower.contains("\\anthropicpbc.claude_")
                || lower.contains("\\application support\\claude\\")
            {
                Some("claude_desktop")
            } else {
                None
            };
            put(&mut entry, "tool", json!(tool));
            put(&mut entry, "created", json!(source.created));
            put(&mut entry, "modified", json!(source.modified));
            put(&mut entry, "accessed", json!(source.accessed));
            put(&mut entry, "changed", json!(source.changed));
            // The file is counted, hashed and given whole: a sign-in file
            // is small, and what it holds is what an examiner asks of it.
            match source.open() {
                Err(e) => put(&mut entry, "error", json!(e.to_string())),
                Ok(file) => {
                    let mut reader = BufReader::new(file);
                    let mut hash = Sha256::new();
                    let mut held = Vec::new();
                    let mut failed = None;
                    loop {
                        match reader.fill_buf() {
                            Ok([]) => break,
                            Ok(bytes) => {
                                hash.update(bytes);
                                held.extend_from_slice(bytes);
                                let read = bytes.len();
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
                            put(&mut entry, "size", json!(held.len() as u64));
                            match String::from_utf8(held) {
                                Ok(text) => {
                                    put(&mut entry, "is_text", json!(true));
                                    put(&mut entry, "text", json!(text));
                                }
                                Err(_) => put(&mut entry, "is_text", json!(false)),
                            }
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

    const MESSAGES: ClaudeCodeMessages = ClaudeCodeMessages {
        id: "claude_code_messages",
        desktop: false,
    };
    const SESSIONS: ClaudeCodeSessions = ClaudeCodeSessions {
        id: "claude_code_sessions",
        desktop: false,
    };

    fn lines(all: &[Value]) -> Vec<u8> {
        let mut out = String::new();
        for line in all {
            out.push_str(&line.to_string());
            out.push('\n');
        }
        out.into_bytes()
    }

    fn with(mut line: Value, more: Value) -> Value {
        line.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        line
    }

    // 2024-03-01 10:20:30.250 UTC.
    const WHEN: i64 = 1_709_288_430_250;
    const AT: &str = "2024-03-01T10:20:30.250Z";
    const TRANSCRIPT: &str =
        "C:\\Users\\ada\\.claude\\projects\\D--work-site\\11111111-2222-3333-4444-555555555555.jsonl";

    fn common(kind: &str, uuid: &str) -> Value {
        json!({
            "type": kind, "uuid": uuid, "parentUuid": null, "sessionId": "session-1",
            "timestamp": AT, "cwd": "D:\\work\\site", "gitBranch": "main",
            "version": "2.1.337", "entrypoint": "cli", "isSidechain": false, "userType": "external"
        })
    }

    fn said(uuid: &str, content: Value, more: Value) -> Value {
        with(
            with(
                common("user", uuid),
                json!({"message": {"role": "user", "content": content}}),
            ),
            more,
        )
    }

    /// One reply, written as Claude Code writes it: a line to each part,
    /// each repeating the whole reply's use of tokens.
    fn reply(uuid: &str, request: &str, block: Value) -> Value {
        with(
            common("assistant", uuid),
            json!({
                "requestId": request,
                "message": {
                    "id": format!("msg-{request}"), "role": "assistant", "model": "example-model",
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 12, "output_tokens": 34, "cache_read_input_tokens": 5,
                              "cache_creation_input_tokens": 6},
                    "content": [block]
                }
            }),
        )
    }

    fn transcript() -> Vec<u8> {
        let mut raw = lines(&[
            // 1: a request a person typed.
            said(
                "u1",
                json!("add a page"),
                json!({"permissionMode": "auto", "origin": {"kind": "human"}}),
            ),
            // 2 to 4: one reply in three lines.
            reply(
                "a1",
                "req-1",
                json!({"type": "thinking", "thinking": "a page is needed"}),
            ),
            reply(
                "a2",
                "req-1",
                json!({"type": "text", "text": "I will add it."}),
            ),
            with(
                reply(
                    "a3",
                    "req-1",
                    json!({"type": "tool_use", "id": "t1", "name": "Write",
                    "input": {"file_path": "D:\\work\\site\\page.html", "content": "<p>hi</p>"}}),
                ),
                json!({"permissionDecision": {"source": "config", "decision": "accept"}}),
            ),
            // 5: a second reply, which ran a command the user refused.
            with(
                reply(
                    "a4",
                    "req-2",
                    json!({"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "dir"}}),
                ),
                json!({"permissionDecision": {"source": "user_temporary", "decision": "reject"}}),
            ),
            // 6: what the tool gave back, written as the user.
            said(
                "u2",
                json!([{"type": "tool_result", "tool_use_id": "t2", "is_error": true,
                "content": [{"type": "text", "text": "not found"}]}]),
                json!({"toolDenialKind": "user"}),
            ),
            // 7: a result that is a picture, with no words.
            said(
                "u3",
                json!([{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "image"}]}]),
                json!({}),
            ),
            // 8 to 12: lines written as the user that no person typed.
            said(
                "u4",
                json!("<task-notification>done</task-notification>"),
                json!({"origin": {"kind": "task-notification"}}),
            ),
            said("u5", json!("a reminder"), json!({"isMeta": true})),
            said(
                "u6",
                json!("what was said before"),
                json!({"isCompactSummary": true}),
            ),
            said(
                "u7",
                json!("<local-command-stdout>ok</local-command-stdout>"),
                json!({}),
            ),
            said(
                "u8",
                json!("find the bug"),
                json!({"isSidechain": true, "agentId": "agent-7"}),
            ),
            // 13 and 14: a command typed, and a picture sent with no words.
            said(
                "u9",
                json!("<command-name>/clear</command-name>"),
                json!({}),
            ),
            said("u10", json!([{"type": "image"}]), json!({})),
            // 15: a request typed while the program was busy.
            json!({"type": "attachment", "sessionId": "session-1", "uuid": "q1", "attachment": {
                "type": "queued_command", "prompt": "and a footer", "commandMode": "prompt",
                "origin": {"kind": "human"}, "timestamp": AT}}),
            // 16: a notice queued the same way.
            json!({"type": "attachment", "sessionId": "session-1", "attachment": {
                "type": "queued_command", "prompt": "<task-notification>x</task-notification>",
                "commandMode": "prompt", "origin": {"kind": "task-notification"}, "timestamp": AT}}),
            // 17: a file attached.
            json!({"type": "attachment", "sessionId": "session-1", "attachment": {
                "type": "file", "filename": "D:\\work\\site\\notes.txt", "content": {}}}),
            // 18: a copy of the conversation as it was sent, which repeats
            // a call already counted.
            json!({"type": "api-request-blob", "sessionId": "session-1", "message": {"role": "assistant",
                "content": [{"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "dir"}}]}}),
            // 19 and 20: a copy kept of a file, and the list of them.
            json!({"type": "file-history-delta", "timestamp": AT, "trackingPath": "D:\\work\\site\\page.html",
                   "backup": {"version": 1}}),
            json!({"type": "file-history-snapshot", "snapshot": {"timestamp": AT, "trackedFileBackups": {}}}),
            // 21 to 24.
            json!({"type": "ai-title", "sessionId": "session-1", "aiTitle": "Add a page"}),
            json!({"type": "cost-state", "totalCostUSD": 0.25}),
            with(
                common("system", "s1"),
                json!({"content": "compacted", "subtype": "compact_boundary"}),
            ),
            with(
                reply("a5", "req-3", json!({"type": "text", "text": "API Error"})),
                json!({"isApiErrorMessage": true, "error": "overloaded"}),
            ),
        ]);
        raw.extend_from_slice(b"\n{not json\n");
        raw
    }

    #[test]
    fn each_line_of_a_transcript_is_an_entry_and_none_is_dropped() {
        let entries = MESSAGES
            .parse(&[SourceFile::from_bytes(TRANSCRIPT, transcript())])
            .unwrap();
        crate::assert_declared_fields("claude_code_messages", MESSAGES.fields(), &entries);
        assert!(MESSAGES.streamed());
        assert_eq!(entries.len(), 25);

        let asked = &entries[0];
        assert_eq!(asked["username"], "ada");
        assert_eq!(asked["project_folder"], "D--work-site");
        assert_eq!(asked["line"], 1);
        assert_eq!(asked["record"], "user");
        assert_eq!(asked["speaker"], "human");
        assert_eq!(asked["origin_kind"], "human");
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

        assert_eq!(entries[1]["thinking"], "a page is needed");
        assert_eq!(entries[1]["speaker"], "assistant");
        assert_eq!(entries[1]["message_id"], "msg-req-1");
        assert_eq!(entries[2]["text"], "I will add it.");
        let wrote = &entries[3];
        assert_eq!(wrote["model"], "example-model");
        assert_eq!(wrote["tool_calls"][0]["name"], "Write");
        assert_eq!(wrote["tool_calls"][0]["input"]["content"], "<p>hi</p>");
        assert_eq!(wrote["file_paths"], json!(["D:\\work\\site\\page.html"]));
        assert_eq!(wrote["stop_reason"], "tool_use");
        assert_eq!(wrote["request_id"], "req-1");
        assert_eq!(wrote["input_tokens"], 12);
        assert_eq!(wrote["output_tokens"], 34);
        assert_eq!(wrote["cache_read_tokens"], 5);
        assert_eq!(wrote["cache_creation_tokens"], 6);
        assert_eq!(wrote["permission_source"], "config");
        assert_eq!(wrote["permission_decision"], "accept");
        assert_eq!(entries[4]["commands"], json!(["dir"]));
        assert_eq!(entries[4]["permission_decision"], "reject");

        let came_back = &entries[5];
        assert_eq!(came_back["speaker"], "tool_result");
        assert_eq!(came_back["text"], Value::Null);
        assert_eq!(came_back["tool_denial_kind"], "user");
        assert_eq!(
            came_back["tool_results"],
            json!([{"tool_use_id": "t2", "is_error": true, "text": "not found", "content_types": ["text"]}])
        );
        // A result with no words says what it holds instead.
        assert_eq!(entries[6]["tool_results"][0]["text"], Value::Null);
        assert_eq!(
            entries[6]["tool_results"][0]["content_types"],
            json!(["image"])
        );

        // The note that a request was stopped is the program's, with or
        // without the marks of a line a person typed; the same words in
        // the middle of what a person wrote are that person's.
        let said = |text: &str| {
            let line = json!({"type": "user", "origin": {"kind": "human"}});
            speaker(&line, false, &[json!({"type": "text"})], Some(text))
        };
        assert_eq!(said("[Request interrupted by user]"), Some("interruption"));
        assert_eq!(
            said("[Request interrupted by user for tool use] "),
            Some("interruption")
        );
        assert_eq!(
            said("why did it say [Request interrupted by user]"),
            Some("human")
        );
        assert!(!is_person(said("[Request interrupted by user]")));

        // What was written as the user and typed by no one.
        let speakers: Vec<&str> = entries[7..14]
            .iter()
            .map(|e| e["speaker"].as_str().unwrap())
            .collect();
        assert_eq!(
            speakers,
            [
                "notification",
                "notice",
                "compact_summary",
                "program_output",
                "helper_task",
                "slash_command",
                "human_attachment",
            ]
        );
        assert_eq!(entries[8]["is_meta"], true);
        assert_eq!(entries[9]["is_compact_summary"], true);
        assert_eq!(entries[11]["agent_id"], "agent-7");
        assert_eq!(entries[11]["is_sidechain"], true);

        // A request typed while the program was busy is in an attachment.
        let queued = &entries[14];
        assert_eq!(queued["record"], "attachment");
        assert_eq!(queued["attachment_type"], "queued_command");
        assert_eq!(queued["speaker"], "queued_human");
        assert_eq!(queued["text"], "and a footer");
        assert_eq!(queued["timestamp"], WHEN);
        assert_eq!(entries[15]["speaker"], Value::Null);
        assert_eq!(
            entries[16]["other_paths"],
            json!(["D:\\work\\site\\notes.txt"])
        );

        // A copy of what was sent is not a turn: nothing is picked out
        // of it, and it is given as stored.
        let copy = &entries[17];
        assert_eq!(copy["record"], "api-request-blob");
        assert_eq!(copy["role"], Value::Null);
        assert_eq!(copy["tool_calls"], json!([]));
        assert_eq!(copy["commands"], json!([]));
        assert!(copy["raw"].as_str().unwrap().contains("tool_use"));

        assert_eq!(
            entries[18]["other_paths"],
            json!(["D:\\work\\site\\page.html"])
        );
        // A list of kept copies has its time inside it.
        assert_eq!(entries[19]["timestamp"], WHEN);
        assert_eq!(entries[20]["title"], "Add a page");
        assert!(entries[20]["raw"].as_str().unwrap().contains("aiTitle"));
        assert_eq!(entries[22]["record"], "system");
        assert_eq!(entries[22]["subtype"], "compact_boundary");
        assert_eq!(entries[22]["text"], "compacted");
        assert_eq!(entries[23]["speaker"], "api_error");
        assert_eq!(entries[23]["api_error"], "overloaded");
        // And a line that is not JSON, with why.
        assert_eq!(entries[24]["line"], 26);
        assert_eq!(entries[24]["raw"], "{not json");
        assert!(entries[24]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
    }

    #[test]
    fn a_transcript_is_summed_up_by_what_was_said_and_done_not_by_its_lines() {
        let entries = SESSIONS
            .parse(&[SourceFile::from_bytes(TRANSCRIPT, transcript())])
            .unwrap();
        crate::assert_declared_fields("claude_code_sessions", &CLAUDE_SESSION_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let session = &entries[0];
        assert_eq!(session["project_folder"], "D--work-site");
        assert_eq!(session["session_id"], "session-1");
        assert_eq!(session["file_id"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(session["is_helper"], false);
        assert_eq!(session["cwds"], json!(["D:\\work\\site"]));
        assert_eq!(session["versions"], json!(["2.1.337"]));
        assert_eq!(session["entrypoints"], json!(["cli"]));
        assert_eq!(session["models"], json!(["example-model"]));
        assert_eq!(session["first_time"], WHEN);
        assert_eq!(session["last_time"], WHEN);
        assert_eq!(session["lines"], 25);
        // Typed: the request, the command and the picture. The request
        // typed while the program was busy is counted apart.
        assert_eq!(session["user_prompts"], 3);
        assert_eq!(session["queued_prompts"], 1);
        // Written as the user by the program: five lines.
        assert_eq!(session["written_as_user"], 5);
        // Two replies in four lines; the error is neither.
        assert_eq!(session["assistant_messages"], 2);
        assert_eq!(session["assistant_lines"], 4);
        // Each reply's tokens once, however many lines it is in.
        assert_eq!(session["input_tokens"], 24);
        assert_eq!(session["output_tokens"], 68);
        // The copy of what was sent adds no call and no command.
        assert_eq!(session["tool_calls"], 2);
        assert_eq!(session["commands_requested"], 1);
        assert_eq!(session["files_named"], 1);
        assert_eq!(session["title"], "Add a page");
        assert_eq!(session["total_cost_usd"], 0.25);
        assert_eq!(session["records"]["user"], 10);
        assert_eq!(session["records"]["api-request-blob"], 1);
        assert_eq!(session["error"], "1 of its lines are not JSON");
    }

    #[test]
    fn a_helpers_transcript_names_the_session_that_started_it() {
        let path =
            "C:\\Users\\ada\\.claude\\projects\\D--work-site\\session-1\\subagents\\agent-7.jsonl";
        let raw = lines(&[
            said(
                "h1",
                json!("find the bug"),
                json!({"agentId": "agent-7", "isSidechain": true}),
            ),
            with(
                reply("h2", "req-9", json!({"type": "text", "text": "found it"})),
                json!({"agentId": "agent-7", "isSidechain": true}),
            ),
        ]);
        let entries = MESSAGES
            .parse(&[SourceFile::from_bytes(path, raw.clone())])
            .unwrap();
        assert_eq!(entries[0]["project_folder"], "D--work-site");
        assert_eq!(entries[0]["speaker"], "helper_task");
        assert_eq!(entries[1]["speaker"], "assistant_helper");
        let sessions = SESSIONS
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        let helper = &sessions[0];
        // The session its lines name, which is the one that started it.
        assert_eq!(helper["session_id"], "session-1");
        assert_eq!(helper["file_id"], "agent-7");
        assert_eq!(helper["is_helper"], true);
        assert_eq!(helper["agent_id"], "agent-7");
        // No person typed in it.
        assert_eq!(helper["user_prompts"], 0);
        assert_eq!(helper["written_as_user"], 1);
        assert_eq!(helper["assistant_messages"], 1);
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

    fn item(kind: &str, payload: Value) -> Value {
        json!({"timestamp": AT, "type": kind, "payload": payload})
    }

    /// A session as a newer Codex writes it, with an event when a command
    /// ends.
    fn rollout() -> Vec<u8> {
        lines(&[
            item(
                "session_meta",
                json!({
                "id": "codex-session-1", "cwd": "D:\\work\\site", "cli_version": "0.131.0",
                "originator": "codex-tui", "source": "cli", "model_provider": "example",
                "git": {"branch": "main", "commit_hash": "abc123", "repository_url": "https://git.example/site"}}),
            ),
            item(
                "turn_context",
                json!({"cwd": "D:\\work\\site", "model": "example-model", "approval_policy": "on-request"}),
            ),
            item(
                "response_item",
                json!({"type": "message", "role": "user",
                "content": [{"type": "input_text", "text": "<environment_context>cwd</environment_context>"}]}),
            ),
            item(
                "event_msg",
                json!({"type": "user_message", "message": "add a page"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call", "name": "shell", "call_id": "c1",
                "arguments": "{\"command\":[\"cmd\",\"/c\",\"dir\"]}"}),
            ),
            item(
                "event_msg",
                json!({
                "type": "exec_command_end", "call_id": "c1", "turn_id": "turn-1", "command": ["cmd", "/c", "dir"],
                "cwd": "D:\\work\\site", "exit_code": 1, "stdout": "", "stderr": "not found", "status": "failed",
                "source": "agent", "duration": {"secs": 2, "nanos": 500_000_000}}),
            ),
            item(
                "response_item",
                json!({"type": "custom_tool_call", "name": "apply_patch", "call_id": "c2",
                "status": "completed", "input": "*** Begin Patch"}),
            ),
            item(
                "event_msg",
                json!({"type": "patch_apply_end", "call_id": "c2", "success": true,
                "changes": {"D:\\work\\site\\page.html": {"type": "add", "content": "<p>hi</p>"}}}),
            ),
            item(
                "response_item",
                json!({"type": "reasoning", "summary": [{"type": "summary_text", "text": "think"}],
                "encrypted_content": "gAAAA"}),
            ),
            item(
                "response_item",
                json!({"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "Done."}]}),
            ),
            item(
                "event_msg",
                json!({"type": "agent_message", "message": "Done."}),
            ),
            item(
                "event_msg",
                json!({"type": "thread_name_updated", "thread_name": "Add a page"}),
            ),
            item("world_state", json!({"state": {"model": "example-model"}})),
        ])
    }

    #[test]
    fn each_line_of_a_codex_session_is_an_entry() {
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(ROLLOUT, rollout())])
            .unwrap();
        crate::assert_declared_fields("codex_events", &CODEX_EVENT_FIELDS, &entries);
        assert_eq!(entries.len(), 13);
        let began = &entries[0];
        assert_eq!(began["record"], "session_meta");
        assert_eq!(began["session_id"], "codex-session-1");
        assert_eq!(began["timestamp"], WHEN);
        assert_eq!(began["cli_version"], "0.131.0");
        assert_eq!(began["originator"], "codex-tui");
        assert_eq!(began["session_source"], "cli");
        assert_eq!(began["git_branch"], "main");
        assert_eq!(began["git_commit"], "abc123");
        assert_eq!(began["git_repository"], "https://git.example/site");
        assert_eq!(began["raw"], Value::Null);
        assert_eq!(entries[1]["model"], "example-model");
        assert_eq!(entries[1]["approval_policy"], "on-request");
        // What Codex wrote as the user is marked, and what a person
        // typed is not.
        assert_eq!(entries[2]["injected"], true);
        assert_eq!(entries[3]["session_id"], "codex-session-1");
        assert_eq!(entries[3]["kind"], "user_message");
        assert_eq!(entries[3]["text"], "add a page");
        assert_eq!(entries[3]["injected"], Value::Null);
        // A call to a tool carries the command it was given.
        assert_eq!(entries[4]["name"], "shell");
        assert_eq!(entries[4]["command"], json!(["cmd", "/c", "dir"]));
        let ran = &entries[5];
        assert_eq!(ran["kind"], "exec_command_end");
        assert_eq!(ran["command"], json!(["cmd", "/c", "dir"]));
        assert_eq!(ran["cwd"], "D:\\work\\site");
        assert_eq!(ran["exit_code"], 1);
        assert_eq!(ran["stderr"], "not found");
        assert_eq!(ran["status"], "failed");
        assert_eq!(ran["duration_ms"], 2500);
        assert_eq!(ran["turn_id"], "turn-1");
        // Where a command came from is not where the session did.
        assert_eq!(ran["command_source"], "agent");
        assert_eq!(ran["session_source"], Value::Null);
        // A tool that takes text has it as what it was given.
        assert_eq!(entries[6]["arguments"], "*** Begin Patch");
        assert_eq!(entries[6]["text"], Value::Null);
        let patched = &entries[7];
        assert_eq!(patched["success"], true);
        assert_eq!(patched["changes"][0]["path"], "D:\\work\\site\\page.html");
        assert_eq!(patched["changes"][0]["type"], "add");
        assert_eq!(patched["changes"][0]["content"], "<p>hi</p>");
        assert_eq!(entries[8]["encrypted"], true);
        assert_eq!(entries[8]["text"], "think");
        assert_eq!(entries[9]["role"], "assistant");
        assert_eq!(entries[9]["text"], "Done.");
        assert_eq!(entries[9]["encrypted"], false);
        assert_eq!(entries[11]["thread_name"], "Add a page");
        // A kind not known here is given as stored.
        assert_eq!(entries[12]["record"], "world_state");
        assert!(entries[12]["raw"].as_str().unwrap().contains("world_state"));

        let sessions = CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, rollout())])
            .unwrap();
        crate::assert_declared_fields("codex_sessions", &CODEX_SESSION_FIELDS, &sessions);
        let session = &sessions[0];
        assert_eq!(session["session_id"], "codex-session-1");
        assert_eq!(session["is_helper"], false);
        assert_eq!(session["cwds"], json!(["D:\\work\\site"]));
        assert_eq!(session["cli_versions"], json!(["0.131.0"]));
        assert_eq!(session["originators"], json!(["codex-tui"]));
        assert_eq!(session["models"], json!(["example-model"]));
        assert_eq!(session["git_branch"], "main");
        assert_eq!(session["lines"], 13);
        assert_eq!(session["user_messages"], 1);
        assert_eq!(session["agent_messages"], 1);
        assert_eq!(session["written_as_user"], 1);
        assert_eq!(session["tool_calls"], 2);
        assert_eq!(session["commands_run"], 1);
        assert_eq!(session["commands_failed"], 1);
        assert_eq!(session["patches_applied"], 1);
        assert_eq!(session["thread_name"], "Add a page");
        assert_eq!(session["records"]["event_msg: exec_command_end"], 1);
        assert_eq!(session["records"]["world_state"], 1);
        assert_eq!(session["error"], Value::Null);
    }

    #[test]
    fn what_a_newer_codex_writes_in_another_shape_is_still_given() {
        let newer = lines(&[
            item(
                "session_meta",
                json!({"id": "newer-1", "cli_version": "0.200.0"}),
            ),
            // How commands are approved is a set of answers, not a word.
            item(
                "turn_context",
                json!({"cwd": "D:\\work\\site", "approval_policy": {"granular": {"rules": true}}}),
            ),
            // What a tool gave back is a list of text parts.
            item(
                "response_item",
                json!({"type": "custom_tool_call_output", "call_id": "c1",
                "output": [{"type": "input_text", "text": "one"}, {"type": "input_text", "text": "two"}]}),
            ),
            // A command that ran is inside an item.
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "e1",
                "command": ["dir", "/b"], "cwd": "D:\\work\\site", "status": "completed",
                "aggregated_output": "page.html", "exit_code": 0,
                "duration": {"secs": 1, "nanos": 500000000}}}),
            ),
        ]);
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(ROLLOUT, newer)])
            .unwrap();
        crate::assert_declared_fields("codex_events", &CODEX_EVENT_FIELDS, &entries);
        assert_eq!(
            entries[1]["approval_policy"],
            json!({"granular": {"rules": true}})
        );
        assert_eq!(entries[2]["output"], "one\ntwo");
        let ran = &entries[3];
        assert_eq!(ran["command"], json!(["dir", "/b"]));
        assert_eq!(ran["cwd"], "D:\\work\\site");
        assert_eq!(ran["status"], "completed");
        assert_eq!(ran["output"], "page.html");
        assert_eq!(ran["exit_code"], 0);
        assert_eq!(ran["duration_ms"], 1500);
        // The item is still given as stored.
        assert!(ran["raw"].as_str().unwrap().contains("CommandExecution"));
    }

    #[test]
    fn commands_and_messages_are_counted_however_a_version_of_codex_writes_them() {
        // An older Codex: no event when a command ends. The command is in
        // the call's arguments and the exit code in what came back.
        let older = lines(&[
            item(
                "session_meta",
                json!({"id": "older", "cli_version": "0.119.0"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call", "name": "shell_command", "call_id": "c1",
                "arguments": "{\"command\":\"dir\",\"workdir\":\"D:\\\\work\"}"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call_output", "call_id": "c1",
                "output": "Exit code: 0\nWall time: 1 seconds\nOutput:\nok"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call", "name": "shell", "call_id": "c2",
                "arguments": "{\"command\":[\"type\",\"x\"]}"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call_output", "call_id": "c2",
                "output": "{\"output\":\"no\",\"metadata\":{\"exit_code\":2,\"duration_seconds\":0.1}}"}),
            ),
            // A tool that runs no command, whose output happens to begin
            // the same way.
            item(
                "response_item",
                json!({"type": "function_call", "name": "update_plan", "call_id": "c3",
                "arguments": "{\"plan\":[]}"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call_output", "call_id": "c3", "output": "Exit code: 9"}),
            ),
        ]);
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(ROLLOUT, older.clone())])
            .unwrap();
        assert_eq!(entries[1]["command"], json!(["dir"]));
        assert_eq!(entries[2]["exit_code"], 0);
        assert_eq!(entries[3]["command"], json!(["type", "x"]));
        assert_eq!(entries[4]["exit_code"], 2);
        assert_eq!(entries[5]["command"], Value::Null);
        let session = &CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, older)])
            .unwrap()[0];
        assert_eq!(session["tool_calls"], 3);
        assert_eq!(session["commands_requested"], 2);
        assert_eq!(session["commands_run"], 2);
        assert_eq!(session["commands_failed"], 1);

        // A command asked for and refused is requested and not run; and
        // a version that records each command run as an item.
        let refused = lines(&[
            item(
                "session_meta",
                json!({"id": "refused", "cli_version": "0.119.0"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call", "name": "shell_command", "call_id": "c1",
                "arguments": "{\"command\":\"del x\"}"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call_output", "call_id": "c1", "output": "rejected by the user"}),
            ),
            item(
                "response_item",
                json!({"type": "function_call", "name": "shell_command", "call_id": "c2",
                "arguments": "{\"command\":\"dir\"}"}),
            ),
        ]);
        let session = &CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, refused)])
            .unwrap()[0];
        assert_eq!(session["commands_requested"], 2);
        assert_eq!(session["commands_run"], 0);
        assert_eq!(session["commands_failed"], 0);
        let as_items = lines(&[
            item(
                "session_meta",
                json!({"id": "items", "cli_version": "0.200.0"}),
            ),
            // A script given to a tool is a call, and not a command.
            item(
                "response_item",
                json!({"type": "custom_tool_call", "name": "exec", "call_id": "c1", "input": "const a = 1;"}),
            ),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "e1",
                "command": ["dir"], "exit_code": 0, "status": "completed"}}),
            ),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "e2",
                "command": ["type", "x"], "exit_code": 1, "status": "failed"}}),
            ),
        ]);
        let session = &CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, as_items)])
            .unwrap()[0];
        assert_eq!(session["tool_calls"], 1);
        assert_eq!(session["commands_requested"], 0);
        assert_eq!(session["commands_run"], 2);
        assert_eq!(session["commands_failed"], 1);

        // A newer Codex: a request and a reply are items, not events.
        // And a helper's session, which says what started it.
        let newer = lines(&[
            item(
                "session_meta",
                json!({"id": "helper-1", "cli_version": "0.174.0", "source": {"subagent": {
                "thread_spawn": {"parent_thread_id": "codex-session-1", "agent_role": "explorer", "depth": 1}}}}),
            ),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {
                "type": "UserMessage", "id": "i1", "content": [{"type": "text", "text": "look in docs"}]}}),
            ),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {
                "type": "AgentMessage", "id": "i2", "content": [{"type": "text", "text": "nothing there"}]}}),
            ),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {
                "type": "Reasoning", "id": "i3", "summary_text": ["weighing it"], "raw_content": []}}),
            ),
        ]);
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(ROLLOUT, newer.clone())])
            .unwrap();
        assert_eq!(entries[0]["session_source"], "subagent");
        assert_eq!(entries[0]["parent_session_id"], "codex-session-1");
        assert_eq!(entries[0]["agent_role"], "explorer");
        assert_eq!(entries[1]["item_type"], "UserMessage");
        assert_eq!(entries[1]["text"], "look in docs");
        assert_eq!(entries[2]["text"], "nothing there");
        assert_eq!(entries[3]["text"], "weighing it");
        // Its shape is new, so the line is kept as stored as well.
        assert!(entries[1]["raw"].is_string());
        let session = &CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, newer)])
            .unwrap()[0];
        assert_eq!(session["is_helper"], true);
        assert_eq!(session["parent_session_id"], "codex-session-1");
        assert_eq!(session["agent_role"], "explorer");
        // What it was asked came from the session that started it.
        assert_eq!(session["user_messages"], 0);
        assert_eq!(session["written_as_user"], 1);
        assert_eq!(session["agent_messages"], 1);

        // A file with nothing in it is still a session file.
        let empty = &CodexSessions
            .parse(&[SourceFile::from_bytes(ROLLOUT, Vec::new())])
            .unwrap()[0];
        assert_eq!(empty["lines"], 0);
        assert_eq!(empty["session_id"], Value::Null);
        assert_eq!(empty["commands_run"], 0);
    }

    #[test]
    fn an_archived_codex_session_says_so_and_a_compressed_one_is_read() {
        let plain = rollout();
        let mut packed = Vec::new();
        ruzstd::encoding::compress(
            &plain[..],
            &mut packed,
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let name = "rollout-2024-03-01T10-20-30-abc";
        let moved = format!("C:\\Users\\ada\\.codex\\archived_sessions\\{name}.jsonl");
        let compressed = format!("{ROLLOUT}.zst");
        let both = format!("/home/ada/.codex/archived_sessions/{name}.jsonl.zst");
        let sources = [
            SourceFile::from_bytes(ROLLOUT, plain.clone()),
            SourceFile::from_bytes(moved.as_str(), plain.clone()),
            SourceFile::from_bytes(compressed.as_str(), packed.clone()),
            SourceFile::from_bytes(both.as_str(), packed.clone()),
            // A compressed file that is cut short, and one that is not
            // compressed at all.
            SourceFile::from_bytes(
                "C:\\Users\\ada\\.codex\\sessions\\cut.jsonl.zst",
                packed[..packed.len() / 2].to_vec(),
            ),
            SourceFile::from_bytes(
                "C:\\Users\\ada\\.codex\\sessions\\plain.jsonl.zst",
                plain.clone(),
            ),
        ];
        let sessions = CodexSessions.parse(&sources).unwrap();
        crate::assert_declared_fields("codex_sessions", &CODEX_SESSION_FIELDS, &sessions);
        assert_eq!(sessions.len(), 6);
        let archived: Vec<bool> = sessions
            .iter()
            .map(|session| session["archived"].as_bool().unwrap())
            .collect();
        assert_eq!(archived, [false, true, false, true, false, false]);
        // The four hold the same session, however they are kept.
        for session in &sessions[..4] {
            assert_eq!(session["session_file_id"], name);
            for field in [
                "session_id",
                "lines",
                "commands_run",
                "first_time",
                "records",
            ] {
                assert_eq!(session[field], sessions[0][field], "{field}");
            }
            assert_eq!(session["error"], Value::Null);
        }
        assert_eq!(sessions[4]["session_file_id"], "cut");
        assert_eq!(sessions[5]["session_file_id"], "plain");

        let events = CodexEvents.parse(&sources).unwrap();
        crate::assert_declared_fields("codex_events", &CODEX_EVENT_FIELDS, &events);
        let of =
            |path: &str| -> Vec<&Value> { events.iter().filter(|e| e["source"] == path).collect() };
        let live = of(ROLLOUT);
        for path in [moved.as_str(), compressed.as_str(), both.as_str()] {
            let same = of(path);
            assert_eq!(same.len(), live.len(), "{path}");
            for (one, other) in same.iter().zip(&live) {
                assert_eq!(one["text"], other["text"]);
                assert_eq!(one["command"], other["command"]);
                assert_eq!(one["archived"], path.contains("archived_sessions"));
            }
        }
        assert!(live.iter().all(|e| e["archived"] == false));
        // What cannot be unpacked is told, after any lines read before.
        for path in [
            "C:\\Users\\ada\\.codex\\sessions\\cut.jsonl.zst",
            "C:\\Users\\ada\\.codex\\sessions\\plain.jsonl.zst",
        ] {
            let last = *of(path).last().unwrap();
            assert!(
                last["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("could not be unpacked"),
                "{path}: {last}"
            );
        }

        assert!(codex_archived(
            "/home/ada/.codex/archived_sessions/2024/a.jsonl"
        ));
        // A file of that name is not a folder of it.
        assert!(!codex_archived(
            "/home/ada/.codex/sessions/archived_sessions"
        ));
        assert_eq!(codex_file_id("a/b/rollout-1.JSONL.ZST"), Some("rollout-1"));
        assert_eq!(codex_file_id("a/b/rollout-1.jsonl"), Some("rollout-1"));
        assert_eq!(codex_file_id("a/b/other.txt"), Some("other"));
    }

    #[test]
    fn a_codex_command_is_counted_once_whichever_way_it_is_written() {
        let summary = |made: Vec<u8>| {
            CodexSessions
                .parse(&[SourceFile::from_bytes(ROLLOUT, made)])
                .unwrap()
                .remove(0)
        };
        let call = |name: &str, id: &str, arguments: &str| {
            item(
                "response_item",
                json!({"type": "function_call", "name": name, "call_id": id, "arguments": arguments}),
            )
        };
        let answer = |id: &str, output: &str| {
            item(
                "response_item",
                json!({"type": "function_call_output", "call_id": id, "output": output}),
            )
        };

        // A session begun by a version that writes no event when a
        // command ends, and carried on by one that does: the event is
        // there for the later command only.
        let carried_on = summary(lines(&[
            item(
                "session_meta",
                json!({"id": "carried-on", "cli_version": "0.90.0"}),
            ),
            call("shell_command", "c1", "{\"command\":\"dir\"}"),
            answer("c1", "Exit code: 3\nWall time: 1 seconds\nOutput:\nno"),
            call("shell_command", "c2", "{\"command\":\"ver\"}"),
            item(
                "event_msg",
                json!({"type": "exec_command_end", "call_id": "c2", "turn_id": "t2",
                "command": ["ver"], "exit_code": 0}),
            ),
            answer("c2", "Exit code: 0\nWall time: 1 seconds\nOutput:\nok"),
        ]));
        assert_eq!(carried_on["commands_requested"], 2);
        assert_eq!(carried_on["commands_run"], 2);
        assert_eq!(carried_on["commands_failed"], 1);

        // `exec_command` names its command `cmd`, and states how the
        // process ended after the time it took.
        let unified = summary(lines(&[
            item("session_meta", json!({"id": "unified", "cli_version": "0.80.0"})),
            call("exec_command", "c1", "{\"cmd\":\"dir\",\"yield_time_ms\":1000}"),
            answer(
                "c1",
                "Chunk ID: a1b2c3\nWall time: 0.1000 seconds\nProcess exited with code 0\nOutput:\nok",
            ),
            call("exec_command", "c2", "{\"cmd\":\"type x\"}"),
            answer(
                "c2",
                "Wall time: 0.1000 seconds\nProcess exited with code 1\nOriginal token count: 4\nOutput:\nno",
            ),
            // Still running when its call was answered, and ended by
            // the time it was looked at again.
            call("exec_command", "c3", "{\"cmd\":\"build\"}"),
            answer(
                "c3",
                "Chunk ID: d4e5f6\nWall time: 10.0000 seconds\nProcess running with session ID 4242\nOutput:\n",
            ),
            call("write_stdin", "c4", "{\"session_id\":4242,\"chars\":\"\"}"),
            answer(
                "c4",
                "Chunk ID: a7b8c9\nWall time: 5.0000 seconds\nProcess exited with code 2\nOutput:\nfailed",
            ),
            // Never looked at again: requested, and not known to have ended.
            call("exec_command", "c5", "{\"cmd\":\"serve\"}"),
            answer(
                "c5",
                "Wall time: 10.0000 seconds\nProcess running with session ID 4343\nOutput:\n",
            ),
            // What a command printed is not how it ended.
            call("exec_command", "c6", "{\"cmd\":\"echo\"}"),
            answer(
                "c6",
                "Wall time: 0.1000 seconds\nProcess exited with code 0\nOutput:\nProcess exited with code 7",
            ),
        ]));
        assert_eq!(unified["tool_calls"], 6);
        assert_eq!(unified["commands_requested"], 5);
        assert_eq!(unified["commands_run"], 4);
        assert_eq!(unified["commands_failed"], 2);
        let entries = CodexEvents
            .parse(&[SourceFile::from_bytes(
                ROLLOUT,
                lines(&[
                    call("exec_command", "c1", "{\"cmd\":\"type x\"}"),
                    answer(
                        "c1",
                        "Wall time: 0.1000 seconds\nProcess exited with code 1\nOutput:\nno",
                    ),
                    item(
                        "response_item",
                        json!({"type": "local_shell_call", "call_id": "c2", "status": "completed",
                        "action": {"type": "exec", "command": ["cmd", "/c", "dir"]}}),
                    ),
                    answer("c2", "A line.\nProcess exited with code 5\nOutput:\n"),
                ]),
            )])
            .unwrap();
        assert_eq!(entries[0]["command"], json!(["type x"]));
        assert_eq!(entries[1]["exit_code"], 1);
        assert_eq!(entries[2]["command"], json!(["cmd", "/c", "dir"]));
        assert_eq!(entries[3]["exit_code"], Value::Null);

        // An older Codex: a call to the shell is a record of its own kind.
        let local = summary(lines(&[
            item(
                "session_meta",
                json!({"id": "local", "cli_version": "0.31.0"}),
            ),
            item(
                "response_item",
                json!({"type": "local_shell_call", "call_id": "c1", "status": "completed",
                "action": {"type": "exec", "command": ["cmd", "/c", "dir"]}}),
            ),
            answer(
                "c1",
                "{\"output\":\"no\",\"metadata\":{\"exit_code\":1,\"duration_seconds\":0.1}}",
            ),
        ]));
        assert_eq!(local["tool_calls"], 1);
        assert_eq!(local["commands_requested"], 1);
        assert_eq!(local["commands_run"], 1);
        assert_eq!(local["commands_failed"], 1);

        // A newer Codex writes the item and the answer for one command,
        // and an item for a command that was refused.
        let both = summary(lines(&[
            item(
                "session_meta",
                json!({"id": "both", "cli_version": "0.174.0"}),
            ),
            call("exec_command", "c1", "{\"cmd\":\"dir\"}"),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "c1",
                "command": ["dir"], "source": "unified_exec_startup", "exit_code": 1, "status": "failed"}}),
            ),
            answer(
                "c1",
                "Wall time: 0.1000 seconds\nProcess exited with code 1\nOutput:\nno",
            ),
            call("exec_command", "c2", "{\"cmd\":\"del x\"}"),
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "c2",
                "command": ["del", "x"], "source": "unified_exec_startup", "status": "declined"}}),
            ),
            answer("c2", "rejected by the user"),
            // A command the person ran: no call asked for it.
            item(
                "event_msg",
                json!({"type": "item_completed", "item": {"type": "CommandExecution", "id": "u1",
                "command": ["ver"], "source": "user_shell", "exit_code": 0, "status": "completed"}}),
            ),
        ]));
        assert_eq!(both["commands_requested"], 2);
        assert_eq!(both["commands_run"], 2);
        assert_eq!(both["commands_failed"], 1);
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
        assert_eq!(entries[0]["is_text"], true);
        assert_eq!(entries[0]["text"], "abc");
        assert_eq!(entries[1]["tool"], "claude_code");
        // What the file holds is given as it is written.
        assert_eq!(entries[1]["text"], "{\"token\":\"made up\"}");
    }

    #[test]
    fn times_tags_and_exit_codes_are_read_however_they_are_written() {
        assert_eq!(written_time("2024-03-01T10:20:30.250Z"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T10:20:30Z"), Some(WHEN - 250));
        assert_eq!(written_time("2024-03-01T10:20:30.2501234Z"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T05:20:30.250-05:00"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T11:20:30.250+0100"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T15:20:30.250+05"), Some(WHEN));
        assert_eq!(written_time("2024-03-01T04:50:30.250-0530"), Some(WHEN));
        assert_eq!(written_time("yesterday"), None);
        assert_eq!(written_time("2024-13-01T10:20:30Z"), None);
        // A time that does not say its zone is not given as UTC.
        assert_eq!(written_time("2024-03-01T10:20:30.250"), None);
        assert_eq!(written_time("2024-03-01 10:20:30"), None);
        // What follows the seconds is a zone or it is nothing.
        for odd in [
            "+5", "+0500x", "+05:0", "+99:00", "+05:99", " UTC", "+05-00",
        ] {
            assert_eq!(
                written_time(&format!("2024-03-01T10:20:30{odd}")),
                None,
                "{odd}"
            );
        }
        assert_eq!(time_of(&json!(WHEN)), Some(WHEN));
        assert_eq!(time_of(&json!(1_709_288_430)), Some(1_709_288_430_000));
        assert_eq!(time_of(&json!(0)), None);
        assert_eq!(project_folder(TRANSCRIPT), Some("D--work-site"));
        assert_eq!(
            project_folder("C:\\Users\\ada\\.claude\\projects\\p\\s\\subagents\\a.jsonl"),
            Some("p")
        );
        assert_eq!(project_folder("C:\\Users\\ada\\x.jsonl"), None);
        assert_eq!(
            lead_tag("  <task-notification>x"),
            Some("task-notification")
        );
        assert_eq!(lead_tag("<command-name attr>x"), Some("command-name"));
        assert_eq!(lead_tag("<3 apples"), None);
        assert_eq!(lead_tag("a < b"), None);
        assert_eq!(lead_tag("<unclosed"), None);
        assert_eq!(codex_exit_code(Some("Exit code: 0\nok")), Some(0));
        assert_eq!(codex_exit_code(Some("  Exit code: -1")), Some(-1));
        assert_eq!(codex_exit_code(Some("Exit code: none")), None);
        assert_eq!(
            codex_exit_code(Some("{\"metadata\":{\"exit_code\":3}}")),
            Some(3)
        );
        assert_eq!(codex_exit_code(Some("{not json")), None);
        assert_eq!(codex_exit_code(Some("all fine")), None);
        assert_eq!(
            codex_command(Some("{\"command\":\"dir\"}")),
            Some(json!(["dir"]))
        );
        assert_eq!(codex_command(Some("{\"plan\":[]}")), None);
        assert_eq!(codex_command(Some("*** Begin Patch")), None);
    }

    #[test]
    fn a_desktop_session_is_read_by_its_own_names_for_time_and_session() {
        let source = SourceFile::from_bytes(
            "C:\\Users\\ada\\AppData\\Local\\Claude-Data\\app\\local-agent-mode-sessions\\a\\b\\local_1\\audit.jsonl",
            lines(&[
                json!({"type": "user", "session_id": "session-9", "_audit_timestamp": AT, "uuid": "u1",
                       "message": {"role": "user", "content": "add a page"}}),
                json!({"type": "system", "subtype": "permission_request", "session_id": "session-9",
                       "_audit_timestamp": AT, "tool_name": "Bash"}),
                json!({"type": "assistant", "sessionId": "session-9", "timestamp": AT, "requestId": "r1",
                       "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}}),
                json!({"type": "user", "session_id": "session-9", "_audit_timestamp": AT, "isReplay": true,
                       "message": {"role": "user", "content": "add a page"}}),
                json!({"type": "user", "session_id": "session-9", "_audit_timestamp": AT,
                       "parent_tool_use_id": "call-1",
                       "message": {"role": "user", "content": [{"type": "text", "text": "find the pages"}]}}),
                json!({"type": "user", "session_id": "session-9", "_audit_timestamp": AT, "isSynthetic": true,
                       "parent_tool_use_id": null,
                       "message": {"role": "user", "content": [{"type": "text", "text": "made up"}]}}),
            ]),
        );
        let desktop = ClaudeCodeMessages {
            id: "claude_desktop_messages",
            desktop: true,
        };
        assert_eq!(desktop.artifact_id(), "claude_desktop_messages");
        let entries = desktop.parse(std::slice::from_ref(&source)).unwrap();
        crate::assert_declared_fields("claude_desktop_messages", desktop.fields(), &entries);
        assert_eq!(entries[0]["session_id"], "session-9");
        assert_eq!(entries[0]["timestamp"], WHEN);
        assert_eq!(entries[0]["speaker"], "human");
        assert_eq!(entries[0]["raw"], Value::Null);
        assert_eq!(entries[1]["subtype"], "permission_request");
        assert!(entries[1]["raw"].as_str().unwrap().contains("Bash"));
        assert_eq!(entries[2]["session_id"], "session-9");
        assert_eq!(entries[3]["speaker"], "replay");
        assert_eq!(entries[4]["speaker"], "helper_task");
        assert_eq!(entries[5]["speaker"], "notice");
        // Read as Claude Code's, the same lines have neither.
        let plain = MESSAGES.parse(std::slice::from_ref(&source)).unwrap();
        assert_eq!(plain[0]["session_id"], Value::Null);
        assert_eq!(plain[0]["timestamp"], Value::Null);
        assert_eq!(plain[1]["raw"], Value::Null);
        let summed = ClaudeCodeSessions {
            id: "claude_desktop_transcripts",
            desktop: true,
        }
        .parse(&[source])
        .unwrap();
        assert_eq!(summed[0]["session_id"], "session-9");
        assert_eq!(summed[0]["first_time"], WHEN);
        assert_eq!(summed[0]["user_prompts"], 1);
        assert_eq!(summed[0]["written_as_user"], 3);
        assert_eq!(summed[0]["assistant_messages"], 1);
    }
}
