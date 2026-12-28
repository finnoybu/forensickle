//! `remote_desktop_tools`: the programs that give someone elsewhere this
//! machine's screen, keyboard, files or a shell, and that are installed
//! as a service so the way in outlasts a restart: RustDesk, NoMachine and
//! MeshCentral's agent (MeshAgent). All three are sold or given away for
//! remote support, and all three are what an intruder installs to come
//! back. What is read is which server each answers to, under which
//! identity, how it is set up, and what its logs say happened.
//!
//! - RustDesk (`~/.config/rustdesk`, root's being the service's; on
//!   Windows `%APPDATA%\RustDesk`, the service's in the LocalService
//!   account's profile;
//!   `~/.local/share/logs/RustDesk`): its identity (`identity`: the id and
//!   permanent password as stored, both sealed with a key of the
//!   machine's; the key pair is not given), its settings (`settings`: the
//!   rendezvous server it registers with, and under `options` a
//!   self-hosted server, relay or key where one is set), the settings of
//!   its own window (`local_settings`), each machine it has connected to
//!   (`peer`, one file each, named for the other side's id), and each
//!   line of its logs (`log`), which say when it started, which id it was
//!   given and which server it reached.
//! - NoMachine (`/usr/NX/etc`, `/usr/NX/var/log`, `~/.nx`; on Windows
//!   `C:\Program Files\NoMachine\etc` and `C:\ProgramData\NoMachine\var\log`,
//!   each session's log in a folder of its own under `node`): each setting
//!   of the server and the node that is not commented out (`setting`),
//!   each server it is told of (`section`), each session it has served
//!   (`session`, from the server's `history`), and each line of the
//!   server's and daemon's logs and of each session's own log (`log`):
//!   the daemon's says which port it listens on and whom it accepts.
//! - MeshAgent (`/usr/local/mesh_services`, `/usr/local/mesh`,
//!   `/opt/meshagent`, on Windows `C:\Program Files\Mesh Agent`): the server it was enrolled with and the device
//!   group it joined (`enrolment`, from the `.msh` file beside the
//!   agent), and each line of its log (`log`), where it keeps one.
//!
//! Columns:
//!   tool            `rustdesk`, `nomachine` or `meshagent`
//!   record          as above
//!   label           a setting's name, a peer's id, a session's id, a
//!                   device group's name, or the log a line is from
//!   value           a setting's value, as stored
//!   server          the server the tool answers to or was told of
//!   account         the identity it has there: RustDesk's sealed id, a
//!                   MeshCentral device group's id, a peer's user name
//!   local_user      the account on this machine a session was for
//!   remote          the other side: a peer's host name, or the address a
//!                   session came from
//!   timestamp       when a log line was written, UTC epoch ms, where the
//!                   log states its offset from UTC (RustDesk's does); for
//!                   a NoMachine session, when it was made
//!   timestamp_local the same as the log writes it, which for NoMachine
//!                   is local time with no offset stated
//!   level           `INFO`, `WARN`, `ERROR`... of a log line
//!   component       the part of the program a line is from, and for
//!                   NoMachine the process that wrote it
//!   message         a log line's text; lines with no time of their own
//!                   are part of the line before
//!   token           a password or secret, as stored
//!   settings        everything else filed with it, as stored
//!   line            the line it is on
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, file_name, text_of};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "tool",
    "record",
    "label",
    "value",
    "server",
    "account",
    "local_user",
    "remote",
    "timestamp",
    "timestamp_local",
    "level",
    "component",
    "message",
    "token",
    "settings",
    "line",
    "error",
];

type Entries = Vec<Map<String, Value>>;
type New<'a> = &'a dyn Fn(&str) -> Map<String, Value>;

fn put(entry: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    entry.insert(key.into(), value.into());
}

/// A value as text, where it is text or a number and not empty.
fn shown(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn tool_of(path: &str) -> Option<&'static str> {
    // On a Mac its settings are in `com.carriez.RustDesk`.
    if path.contains("/rustdesk/") || path.contains("RustDesk/") {
        Some("rustdesk")
    } else if path.starts_with("/usr/NX/") || path.contains("/.nx/") || path.contains("/NoMachine/")
    {
        Some("nomachine")
    } else if path.starts_with("/usr/local/mesh")
        || path.starts_with("/opt/meshagent")
        || path.contains("/Mesh Agent/")
    {
        Some("meshagent")
    } else {
        None
    }
}

/// The folder a file is in, by its own name.
fn folder_of(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    parts.next();
    parts.next().unwrap_or_default()
}

/// Milliseconds since 1970 for a date and time of day, less an offset
/// from UTC in minutes.
fn epoch_ms(date: &str, time: &str, offset_minutes: i64) -> Option<i64> {
    let number = |text: &str, range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (
        number(date, 0..4)?,
        number(date, 5..7)?,
        number(date, 8..10)?,
    );
    let (hour, minute, second) = (
        number(time, 0..2)?,
        number(time, 3..5)?,
        number(time, 6..8)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let ms = match time.get(8..).and_then(|rest| rest.strip_prefix('.')) {
        Some(digits) => format!("{digits:0<3}").get(..3)?.parse::<i64>().ok()?,
        None => 0,
    };
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some(((days * 24 + hour) * 60 + minute - offset_minutes) * 60_000 + second * 1000 + ms)
}

/// `+05:30` or `-0500` as minutes east of UTC.
fn offset_minutes(text: &str) -> Option<i64> {
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 4 {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = digits[2..].parse().ok()?;
    Some(sign * (hours * 60 + minutes))
}

// ------------------------------------------------------------------- TOML

/// One value of the TOML these tools write: text in either kind of
/// quotes, a number, true or false, or a list of such, lists included.
fn toml_value(text: &str) -> (Value, &str) {
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix('[') {
        let mut items = Vec::new();
        let mut rest = rest;
        loop {
            rest = rest.trim_start_matches([' ', '\t', '\n', '\r', ',']);
            if let Some(after) = rest.strip_prefix(']') {
                return (Value::Array(items), after);
            }
            if rest.is_empty() {
                return (Value::Array(items), rest);
            }
            let (item, after) = toml_value(rest);
            // Nothing was taken: step over what cannot be read.
            if after.len() == rest.len() {
                return (Value::Array(items), "");
            }
            items.push(item);
            rest = after;
        }
    }
    if let Some(rest) = text.strip_prefix('\'') {
        let end = rest.find('\'').unwrap_or(rest.len());
        return (json!(rest[..end]), rest.get(end + 1..).unwrap_or_default());
    }
    if let Some(rest) = text.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => return (json!(out), &rest[at + 1..]),
                '\\' => match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, other)) => out.push(other),
                    None => {}
                },
                other => out.push(other),
            }
        }
        return (json!(out), "");
    }
    let end = text.find([',', ']', '\n', '\r', '#']).unwrap_or(text.len());
    let word = text[..end].trim();
    let value = match word {
        "true" => json!(true),
        "false" => json!(false),
        _ => word
            .parse::<i64>()
            .map(|n| json!(n))
            .or_else(|_| word.parse::<f64>().map(|n| json!(n)))
            .unwrap_or_else(|_| json!(word)),
    };
    (value, &text[end..])
}

/// A TOML file as these tools write one: `key = value` lines, a value
/// that is a list running over as many lines as it needs, and `[table]`
/// headings one level deep.
fn toml(text: &str) -> Map<String, Value> {
    let mut top = Map::new();
    let mut table: Option<String> = None;
    let mut rest = text;
    while !rest.is_empty() {
        let line_end = rest.find('\n').map_or(rest.len(), |at| at + 1);
        let line = rest[..line_end].trim();
        if line.is_empty() || line.starts_with('#') {
            rest = &rest[line_end..];
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = name.trim().trim_matches(['"', '\'']).to_string();
            top.entry(name.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            table = Some(name);
            rest = &rest[line_end..];
            continue;
        }
        let Some(equals) = rest[..line_end].find('=') else {
            rest = &rest[line_end..];
            continue;
        };
        let key = rest[..equals].trim().trim_matches(['"', '\'']).to_string();
        let (value, after) = toml_value(&rest[equals + 1..]);
        match table.as_ref().and_then(|name| top.get_mut(name)) {
            Some(Value::Object(inner)) => {
                inner.insert(key, value);
            }
            _ => {
                top.insert(key, value);
            }
        }
        // On to the line after the value's end.
        rest = after.find('\n').map_or("", |at| &after[at + 1..]);
    }
    top
}

// --------------------------------------------------------------- RustDesk

fn rustdesk_settings(path: &str, name: &str, text: &str, new: New, out: &mut Entries) {
    let mut file = toml(text);
    if path.contains("/peers/") {
        let mut entry = new("peer");
        put(
            &mut entry,
            "label",
            name.strip_suffix(".toml").unwrap_or(name),
        );
        let info = file.get("info").cloned().unwrap_or(Value::Null);
        put(&mut entry, "remote", json!(shown(info.get("hostname"))));
        put(&mut entry, "account", json!(shown(info.get("username"))));
        put(&mut entry, "settings", Value::Object(file));
        out.push(entry);
        return;
    }
    let record = match name {
        "RustDesk.toml" => "identity",
        "RustDesk2.toml" => "settings",
        _ => "local_settings",
    };
    let mut entry = new(record);
    if record == "identity" {
        // The private half of the key pair lets another machine pass for
        // this one: said to be there, and not given.
        if file.contains_key("key_pair") {
            file.insert("key_pair".into(), json!("(not given)"));
        }
        put(&mut entry, "account", json!(shown(file.get("enc_id"))));
        put(&mut entry, "token", json!(shown(file.get("password"))));
    }
    if record == "settings" {
        let own = file
            .get("options")
            .and_then(|options| shown(options.get("custom-rendezvous-server")));
        put(
            &mut entry,
            "server",
            json!(own.or_else(|| shown(file.get("rendezvous_server")))),
        );
    }
    put(&mut entry, "settings", Value::Object(file));
    out.push(entry);
}

/// `[2026-03-04 09:12:44.123456 -05:00] INFO [src/server.rs:12] text`
fn rustdesk_log(label: &str, text: &str, new: New, out: &mut Entries) {
    for (index, line) in text.lines().enumerate() {
        let head = line
            .strip_prefix('[')
            .and_then(|rest| rest.split_once("] "));
        let parsed = head.and_then(|(stamp, rest)| {
            let mut parts = stamp.split(' ');
            let (date, time, offset) = (parts.next()?, parts.next()?, parts.next()?);
            let (level, rest) = rest.split_once(' ')?;
            let (component, message) = rest
                .strip_prefix('[')
                .and_then(|rest| rest.split_once("] "))
                .unwrap_or(("", rest));
            Some((date, time, offset, level, component, message))
        });
        match parsed {
            Some((date, time, offset, level, component, message)) => {
                let mut entry = new("log");
                put(&mut entry, "label", label);
                put(
                    &mut entry,
                    "timestamp",
                    json!(offset_minutes(offset).and_then(|minutes| epoch_ms(date, time, minutes))),
                );
                put(
                    &mut entry,
                    "timestamp_local",
                    format!("{date} {time} {offset}"),
                );
                put(&mut entry, "level", level);
                put(
                    &mut entry,
                    "component",
                    json!(Some(component).filter(|c| !c.is_empty())),
                );
                put(&mut entry, "message", message);
                put(&mut entry, "line", index + 1);
                out.push(entry);
            }
            None => continued(label, line, index, new, out),
        }
    }
}

/// A line with no time of its own: part of the line before, or where
/// there is none, a line by itself.
fn continued(label: &str, line: &str, index: usize, new: New, out: &mut Entries) {
    if line.trim().is_empty() {
        return;
    }
    if let Some(Value::String(message)) = out
        .last_mut()
        .filter(|last| last.get("record") == Some(&json!("log")) && last["label"] == label)
        .and_then(|last| last.get_mut("message"))
    {
        message.push('\n');
        message.push_str(line);
        return;
    }
    let mut entry = new("log");
    put(&mut entry, "label", label);
    put(&mut entry, "message", line);
    put(&mut entry, "line", index + 1);
    out.push(entry);
}

// -------------------------------------------------------------- NoMachine

/// A value of a NoMachine settings file, out of its quotes.
fn unquoted(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(text)
}

/// `server.cfg` and `node.cfg`: `Key value` lines, most of them
/// commented out and so not in force, and `Section "kind"` blocks.
fn nomachine_settings(text: &str, new: New, out: &mut Entries) {
    let mut section: Option<(String, Map<String, Value>, usize)> = None;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once([' ', '\t']).unwrap_or((line, ""));
        let value = unquoted(value);
        if key == "Section" {
            section = Some((value.to_string(), Map::new(), index + 1));
        } else if key == "EndSection" {
            if let Some((kind, settings, at)) = section.take() {
                let mut entry = new("section");
                put(&mut entry, "label", kind);
                let host = shown(settings.get("Host"));
                let port = shown(settings.get("Port"));
                put(
                    &mut entry,
                    "server",
                    json!(match (host, port) {
                        (Some(host), Some(port)) => Some(format!("{host}:{port}")),
                        (host, _) => host,
                    }),
                );
                put(&mut entry, "settings", Value::Object(settings));
                put(&mut entry, "line", at);
                out.push(entry);
            }
        } else if let Some((_, settings, _)) = section.as_mut() {
            settings.insert(key.to_string(), json!(value));
        } else {
            let mut entry = new("setting");
            put(&mut entry, "label", key);
            put(&mut entry, "value", value);
            put(&mut entry, "line", index + 1);
            out.push(entry);
        }
    }
}

/// `96231 96257 2026-12-26 14:53:42 542.616 NXSERVER text`: the process
/// and thread, the date and time of day, the thousandths and millionths
/// of the second, then the text.
/// The start of a line of a NoMachine log: the process, the time as
/// written, and the rest. Most of its logs write
/// `<process> <thread> 2026-12-28 01:58:51 553.231 <message>`; on Windows
/// the service's log leaves out the date (`<process> <thread> 01:58:13
/// 720.003 <message>`), and the USB log writes `28.12.2026 01:58:46  -
/// <message>` with no process. Times are kept as written: the logs give
/// local time with no offset.
fn nomachine_line(line: &str) -> Option<(Option<&str>, String, &str)> {
    let is_number = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    let is_time = |word: &str| word.len() == 8 && word.bytes().filter(|&b| b == b':').count() == 2;
    let mut parts = line.splitn(6, ' ');
    let (first, second, third) = (parts.next()?, parts.next()?, parts.next()?);
    if is_number(first) && is_number(second) {
        if third.len() == 10 {
            let (time, fraction, message) = (parts.next()?, parts.next()?, parts.next()?);
            let (ms, _) = fraction.split_once('.')?;
            return is_number(ms).then(|| (Some(first), format!("{third} {time}.{ms}"), message));
        }
        if is_time(third) {
            let mut rest = line.splitn(5, ' ').skip(3);
            let (fraction, message) = (rest.next()?, rest.next()?);
            let (ms, _) = fraction.split_once('.')?;
            return is_number(ms).then(|| (Some(first), format!("{third}.{ms}"), message));
        }
        return None;
    }
    // `28.12.2026 01:58:46  - cleaning registry`
    let day = first.as_bytes();
    if first.len() == 10 && day[2] == b'.' && day[5] == b'.' && is_time(second) {
        let message = line[first.len() + 1 + second.len()..]
            .trim_start()
            .strip_prefix("- ")?;
        return Some((None, format!("{first} {second}"), message.trim()));
    }
    None
}

fn nomachine_log(label: &str, text: &str, new: New, out: &mut Entries) {
    for (index, line) in text.lines().enumerate() {
        let parsed = nomachine_line(line);
        match parsed {
            Some((process, stamp, message)) => {
                // What comes first is the part of the program, where it
                // is a word in capitals or ends in a colon.
                // The USB log, which names no process, has no such part.
                let (component, message) = match message.split_once(' ') {
                    Some((first, rest))
                        if process.is_some()
                            && (first.ends_with(':')
                                || first.chars().all(|c| c.is_ascii_uppercase())) =>
                    {
                        (Some(first.trim_end_matches(':')), rest)
                    }
                    _ => (None, message),
                };
                let mut entry = new("log");
                put(&mut entry, "label", label);
                put(&mut entry, "timestamp_local", stamp);
                put(
                    &mut entry,
                    "component",
                    json!(Some(match (component, process) {
                        (Some(part), Some(process)) => format!("{part} (process {process})"),
                        (Some(part), None) => part.to_string(),
                        (None, Some(process)) => format!("process {process}"),
                        (None, None) => String::new(),
                    })
                    .filter(|text| !text.is_empty())),
                );
                put(&mut entry, "message", message);
                put(&mut entry, "line", index + 1);
                out.push(entry);
            }
            None => {
                // A session's log says in `Session: ...` lines when it was
                // started and when it began, ended or failed: each stands by
                // itself, its time written in its words.
                if let Some(message) = line.strip_prefix("Session: ") {
                    let mut entry = new("log");
                    put(&mut entry, "label", label);
                    put(&mut entry, "component", "Session");
                    put(&mut entry, "message", message);
                    put(&mut entry, "line", index + 1);
                    out.push(entry);
                    continue;
                }
                // `Info: ...`, `Warning: ...` and `Error: ...` lines carry
                // no time and stand by themselves.
                let level = ["Info", "Warning", "Error"]
                    .into_iter()
                    .find(|level| line.starts_with(&format!("{level}: ")));
                match level {
                    Some(level) => {
                        let mut entry = new("log");
                        put(&mut entry, "label", label);
                        put(&mut entry, "level", level.to_ascii_uppercase());
                        put(&mut entry, "message", &line[level.len() + 2..]);
                        put(&mut entry, "line", index + 1);
                        out.push(entry);
                    }
                    None => continued(label, line, index, new, out),
                }
            }
        }
    }
}

/// The server's `history`: a line of column names, then one line for
/// each session it has served.
fn nomachine_history(text: &str, new: New, out: &mut Entries) {
    let mut lines = text.lines().enumerate();
    let Some((_, header)) = lines.next() else {
        return;
    };
    let columns: Vec<&str> = header.split(',').map(str::trim).collect();
    for (index, line) in lines {
        if line.trim().is_empty() {
            continue;
        }
        let mut settings = Map::new();
        for (column, value) in columns.iter().zip(line.split(',')) {
            settings.insert((*column).to_string(), json!(value.trim()));
        }
        let column = |name: &str| shown(settings.get(name));
        let mut entry = new("session");
        put(&mut entry, "label", json!(column("sessionId")));
        put(&mut entry, "local_user", json!(column("userName")));
        // The column is spelled so in the file.
        put(
            &mut entry,
            "remote",
            json!(column("foreignAddres").or_else(|| column("foreignAddress"))),
        );
        put(&mut entry, "value", json!(column("status")));
        // When the session was made, which the file gives in seconds
        // since 1970.
        put(
            &mut entry,
            "timestamp",
            json!(column("creationTime")
                .and_then(|seconds| seconds.parse::<i64>().ok())
                .filter(|seconds| *seconds > 0)
                .map(|seconds| seconds * 1000)),
        );
        put(&mut entry, "settings", Value::Object(settings));
        put(&mut entry, "line", index + 1);
        out.push(entry);
    }
}

// -------------------------------------------------------------- MeshAgent

/// The `.msh` file beside the agent: `Key=value` lines the server wrote
/// when the installer was made. The text of the installer's own window,
/// in every language, is in it too and is left out.
fn meshagent_enrolment(text: &str, new: New, out: &mut Entries) {
    let mut settings = Map::new();
    for line in text.lines() {
        if let Some((key, value)) = line.trim().split_once('=') {
            if !key.eq_ignore_ascii_case("translation") && !key.is_empty() {
                settings.insert(key.to_string(), json!(value));
            }
        }
    }
    if settings.is_empty() {
        return;
    }
    let mut entry = new("enrolment");
    put(&mut entry, "label", json!(shown(settings.get("MeshName"))));
    put(
        &mut entry,
        "server",
        json!(shown(settings.get("MeshServer"))),
    );
    put(&mut entry, "account", json!(shown(settings.get("MeshID"))));
    put(&mut entry, "settings", Value::Object(settings));
    out.push(entry);
}

fn read(source: &SourceFile, tool: &str, out: &mut Entries) -> Result<(), String> {
    let path = source.original_path.as_str();
    let name = file_name(path);
    let new = |record: &str| {
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "tool", tool);
        put(&mut entry, "record", record);
        entry
    };
    let is_log = name.ends_with(".log") || name.contains(".log.");
    // Files that are not text, and the installer's own log, say nothing
    // here: they travel in the package when the profile collects them.
    let skipped = match tool {
        "rustdesk" => !(name.ends_with(".toml") || is_log),
        "nomachine" => {
            !(name.ends_with(".cfg") || is_log || name == "history" || name == "session")
                || name == "install.log"
                || name == "update.log"
                || name == "player.cfg"
        }
        _ => !(name.ends_with(".msh") || is_log || name.ends_with(".txt")),
    };
    if skipped {
        return Ok(());
    }
    let text = text_of(source).map_err(|e| e.to_string())?;
    match tool {
        "rustdesk" if is_log => rustdesk_log(folder_of(path), &text, &new, out),
        "rustdesk" => rustdesk_settings(path, name, &text, &new, out),
        "nomachine" if name.ends_with(".cfg") => nomachine_settings(&text, &new, out),
        "nomachine" if name == "history" => nomachine_history(&text, &new, out),
        "nomachine" if name == "session" => nomachine_log(folder_of(path), &text, &new, out),
        "nomachine" => nomachine_log(name, &text, &new, out),
        "meshagent" if name.ends_with(".msh") => meshagent_enrolment(&text, &new, out),
        _ => {
            for (index, line) in text.lines().enumerate() {
                continued(name, line, index, &new, out);
            }
        }
    }
    Ok(())
}

pub struct RemoteDesktopTools;

impl Parser for RemoteDesktopTools {
    fn artifact_id(&self) -> &'static str {
        "remote_desktop_tools"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Macos, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &[], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut out = Entries::new();
    for source in sources {
        let Some(tool) = tool_of(&source.original_path) else {
            continue;
        };
        if let Err(why) = read(source, tool, &mut out) {
            let mut entry = begin(source, FIELDS);
            put(&mut entry, "tool", tool);
            put(&mut entry, "error", why);
            out.push(entry);
        }
    }
    Ok(out.into_iter().map(Value::Object).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(files: &[(&str, &str)]) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .iter()
            .map(|(path, text)| SourceFile::from_bytes(*path, text.as_bytes().to_vec()))
            .collect();
        let entries = RemoteDesktopTools.parse(&sources).unwrap();
        crate::assert_declared_fields("remote_desktop_tools", FIELDS, &entries);
        entries
    }

    #[test]
    fn rustdesk_identity_settings_and_peers() {
        let entries = read(&[
            (
                "/root/.config/rustdesk/RustDesk.toml",
                "enc_id = '00made-up-id'\npassword = '01made-up-password'\nsalt = 'made-up-salt'\nkey_pair = [\n    [\n    1,\n    2,\n],\n    [\n    3,\n    4,\n],\n]\nkey_confirmed = true\n\n[keys_confirmed]\nrs-ny = true\n",
            ),
            (
                "/home/ada/.config/rustdesk/RustDesk2.toml",
                "rendezvous_server = 'rs.example.invalid:21116'\nnat_type = 1\nserial = 0\nunlock_pin = ''\n\n[options]\nlocal-ip-addr = '192.0.2.7'\ncustom-rendezvous-server = 'own.example.invalid'\n",
            ),
            (
                "/home/ada/.config/rustdesk/peers/123456789.toml",
                "password = [1, 2, 3]\nsize = [0, 0, 1280, 720]\n\n[info]\nusername = \"grace\"\nhostname = \"lab-host\"\nplatform = \"Linux\"\n",
            ),
            ("/home/ada/.config/rustdesk/peers/notes.bin", "not read"),
        ]);
        assert_eq!(entries.len(), 3);
        let identity = &entries[0];
        assert_eq!(
            (
                &identity["tool"],
                &identity["record"],
                &identity["username"]
            ),
            (&json!("rustdesk"), &json!("identity"), &json!("root"))
        );
        assert_eq!(identity["account"], "00made-up-id");
        assert_eq!(identity["token"], "01made-up-password");
        assert_eq!(identity["settings"]["key_pair"], "(not given)");
        assert_eq!(identity["settings"]["key_confirmed"], true);
        assert_eq!(identity["settings"]["keys_confirmed"]["rs-ny"], true);
        let settings = &entries[1];
        assert_eq!(settings["record"], "settings");
        assert_eq!(settings["server"], "own.example.invalid");
        assert_eq!(
            settings["settings"]["rendezvous_server"],
            "rs.example.invalid:21116"
        );
        assert_eq!(settings["settings"]["nat_type"], 1);
        assert_eq!(
            settings["settings"]["options"]["local-ip-addr"],
            "192.0.2.7"
        );
        let peer = &entries[2];
        assert_eq!(
            (
                &peer["record"],
                &peer["label"],
                &peer["remote"],
                &peer["account"]
            ),
            (
                &json!("peer"),
                &json!("123456789"),
                &json!("lab-host"),
                &json!("grace")
            )
        );
        assert_eq!(peer["settings"]["size"], json!([0, 0, 1280, 720]));
    }

    #[test]
    fn rustdesk_log_lines_with_their_offset_from_utc() {
        let entries = read(&[(
            "/home/ada/.local/share/logs/RustDesk/server/rustdesk_rCURRENT.log",
            "[2026-03-04 09:12:44.123456 -05:00] INFO [src/core_main.rs:397] start --server with user ada\n[2026-03-04 09:12:45.000001 -05:00] ERROR [src/ffmpeg.rs:34] Failed to start.\n\nmore of the same\n[2026-03-04 09:12:46.5 +05:30] WARN no component here\n",
        )]);
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(
            (&first["record"], &first["label"], &first["level"]),
            (&json!("log"), &json!("server"), &json!("INFO"))
        );
        // 2026-03-04 14:12:44.123 UTC
        assert_eq!(first["timestamp"], json!(1_772_633_564_123i64));
        assert_eq!(
            first["timestamp_local"],
            "2026-03-04 09:12:44.123456 -05:00"
        );
        assert_eq!(first["component"], "src/core_main.rs:397");
        assert_eq!(first["message"], "start --server with user ada");
        assert_eq!(entries[1]["message"], "Failed to start.\nmore of the same");
        assert_eq!(entries[1]["line"], 2);
        // 2026-03-04 03:42:46.500 UTC
        assert_eq!(entries[2]["timestamp"], json!(1_772_595_766_500i64));
        assert_eq!(entries[2]["component"], Value::Null);
    }

    #[test]
    fn nomachine_settings_logs_and_sessions() {
        let entries = read(&[
            (
                "/usr/NX/etc/server.cfg",
                "# A comment\n#EnableUserDB 0\nConfigFileVersion 4.0\nClientConnectionMethods NX,SSH\nWebReferrer \"\"\nSection \"Server\"\nName \"Connection to localhost\"\nHost 127.0.0.1\nPort 4000\nEndSection\n",
            ),
            (
                "/usr/NX/var/log/server.log",
                "96587 96587 2026-03-04 09:12:46 436.707 NXSERVER Starting LPE 10.3.10 and services.\nCOOKIE: bad line\n97251 97271 2026-03-04 09:12:49 976.596 NXSERVER ServerSession/ServerSession: ERROR! No file.\n",
            ),
            (
                "/usr/NX/var/log/daemon.log",
                "Info: Server started with pid 96701 on Wed Mar 4 09:12:46 2026.\nInfo: Listening for connections on any interface on port 4000.\n",
            ),
            (
                "/usr/NX/var/log/history",
                "sessionId,status,userName,creationTime,endTime,foreignAddres\nABCDEF0123,Finished,ada,1772633564,1772633664,192.0.2.9\n",
            ),
            (
                "/home/ada/.nx/R-localhost-1-ABCD/session",
                "Info: Starting NoMachine version 10.3.10.\n96975 96975 2026-03-04 09:12:48 706.828 Main: Creating the client session.\n",
            ),
            ("/usr/NX/var/log/install.log", "NX> 700 Result: OK.\n"),
            ("/home/ada/.nx/config/player.cfg", "<NXClientSettings />"),
        ]);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };
        let settings = of("setting");
        assert_eq!(settings.len(), 3);
        assert_eq!(
            (
                &settings[1]["label"],
                &settings[1]["value"],
                &settings[1]["line"]
            ),
            (
                &json!("ClientConnectionMethods"),
                &json!("NX,SSH"),
                &json!(4)
            )
        );
        assert_eq!(settings[2]["value"], "");
        let section = of("section")[0];
        assert_eq!(
            (&section["label"], &section["server"]),
            (&json!("Server"), &json!("127.0.0.1:4000"))
        );
        assert_eq!(section["settings"]["Name"], "Connection to localhost");
        let logs = of("log");
        assert_eq!(logs.len(), 6);
        assert_eq!(
            (
                &logs[0]["label"],
                &logs[0]["timestamp_local"],
                &logs[0]["component"]
            ),
            (
                &json!("server.log"),
                &json!("2026-03-04 09:12:46.436"),
                &json!("NXSERVER (process 96587)")
            )
        );
        assert_eq!(
            logs[0]["message"],
            "Starting LPE 10.3.10 and services.\nCOOKIE: bad line"
        );
        assert_eq!(logs[0]["timestamp"], Value::Null);
        assert_eq!(
            (&logs[2]["label"], &logs[2]["level"]),
            (&json!("daemon.log"), &json!("INFO"))
        );
        assert_eq!(
            logs[3]["message"],
            "Listening for connections on any interface on port 4000."
        );
        assert_eq!(
            (&logs[5]["label"], &logs[5]["component"]),
            (&json!("R-localhost-1-ABCD"), &json!("Main (process 96975)"))
        );
        let session = of("session")[0];
        assert_eq!(
            (
                &session["label"],
                &session["local_user"],
                &session["remote"]
            ),
            (&json!("ABCDEF0123"), &json!("ada"), &json!("192.0.2.9"))
        );
        assert_eq!(session["value"], "Finished");
        assert_eq!(session["timestamp"], json!(1_772_633_564_000i64));
        assert_eq!(session["settings"]["endTime"], "1772633664");
        assert!(entries.iter().all(|e| e["tool"] == "nomachine"));
    }

    #[test]
    fn meshagent_enrolment_without_the_installers_text() {
        let entries = read(&[
            (
                "/usr/local/mesh_services/meshagent/meshagent.msh",
                "\nMeshName=lab-group\nMeshType=2\nMeshID=0xABCDEF\nServerID=0123ABCD\nMeshServer=wss://mesh.example.invalid:443/agent.ashx\ntranslation={\"en\":{\"agent\":\"Agent\"}}\n",
            ),
            ("/usr/local/mesh_services/meshagent/meshagent.db", "\u{0}\u{0}"),
            (
                "/usr/local/mesh_services/meshagent/meshagent.log",
                "a line of the log\n",
            ),
        ]);
        assert_eq!(entries.len(), 2);
        let enrolment = &entries[0];
        assert_eq!(
            (
                &enrolment["tool"],
                &enrolment["record"],
                &enrolment["label"]
            ),
            (
                &json!("meshagent"),
                &json!("enrolment"),
                &json!("lab-group")
            )
        );
        assert_eq!(
            enrolment["server"],
            "wss://mesh.example.invalid:443/agent.ashx"
        );
        assert_eq!(enrolment["account"], "0xABCDEF");
        assert_eq!(enrolment["settings"]["MeshType"], "2");
        assert!(enrolment["settings"].get("translation").is_none());
        assert_eq!(
            (&entries[1]["record"], &entries[1]["message"]),
            (&json!("log"), &json!("a line of the log"))
        );
    }
    #[test]
    fn the_same_files_where_windows_keeps_them() {
        let entries = read(&[
            (
                r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml",
                "rendezvous_server = 'rs.example.invalid:21116'\nnat_type = 1\n",
            ),
            (
                r"C:\Users\ada\AppData\Roaming\RustDesk\config\peers\123456789.toml",
                "[info]\nusername = 'ada'\nhostname = 'lab-peer'\n",
            ),
            (r"C:\Program Files\NoMachine\etc\server.cfg", "EnableUPnP none\n#EnableNXDisplayOutput 1\n"),
            (
                r"C:\Program Files\Mesh Agent\MeshAgent.msh",
                "MeshName=lab-group\nMeshID=0xABCDEF\nMeshServer=wss://mesh.example.invalid:443/agent.ashx\n",
            ),
        ]);
        let tools: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e["tool"].as_str().unwrap(), e["record"].as_str().unwrap()))
            .collect();
        assert!(tools.contains(&("rustdesk", "settings")), "{tools:?}");
        assert!(tools.contains(&("rustdesk", "peer")), "{tools:?}");
        assert!(tools.contains(&("nomachine", "setting")), "{tools:?}");
        assert!(tools.contains(&("meshagent", "enrolment")), "{tools:?}");
        let peer = entries.iter().find(|e| e["record"] == "peer").unwrap();
        assert_eq!(peer["label"], "123456789");
        assert_eq!(peer["remote"], "lab-peer");
        assert!(entries
            .iter()
            .all(|e| e["path"].as_str().unwrap().starts_with("C:\\")));
        let mesh = entries.iter().find(|e| e["tool"] == "meshagent").unwrap();
        assert_eq!(mesh["server"], "wss://mesh.example.invalid:443/agent.ashx");
    }
    #[test]
    fn nomachine_logs_on_windows_with_no_date_or_the_day_first() {
        let entries = read(&[
            (
                r"C:\ProgramData\NoMachine\var\log\service.log",
                "612 4644 01:58:10 618.816 RemoveDriverPackage: ERROR! Cannot update driver status.\nWinapi code is : '2'.\n612 4644 01:58:13 720.003 Win7GetDefaultAudio: WINAPI code is: '0'.\n",
            ),
            (
                r"C:\ProgramData\NoMachine\var\log\usb.log",
                "28.12.2026 01:58:46  - NX - cleaning registry\n28.12.2026 01:58:46  -           Start service             \n",
            ),
        ]);
        let service: Vec<&Value> = entries
            .iter()
            .filter(|e| e["label"] == "service.log")
            .collect();
        assert_eq!(service.len(), 2);
        assert_eq!(service[0]["timestamp_local"], "01:58:10.618");
        assert_eq!(service[0]["component"], "RemoveDriverPackage (process 612)");
        // A line with no time of its own goes with the one before.
        assert!(service[0]["message"]
            .as_str()
            .unwrap()
            .ends_with("Winapi code is : '2'."));
        let usb: Vec<&Value> = entries.iter().filter(|e| e["label"] == "usb.log").collect();
        assert_eq!(usb.len(), 2);
        assert_eq!(usb[0]["timestamp_local"], "28.12.2026 01:58:46");
        assert_eq!(usb[0]["message"], "NX - cleaning registry");
        assert_eq!(usb[1]["message"], "Start service");
    }
    #[test]
    fn a_session_line_stands_by_itself() {
        let entries = read(&[(
            "/home/ada/.nx/node/C-lab-1001-ABCDEF/session",
            "NXAGENT - Version 10.3.10\n\nCopyright (C) 2001, 2026 NoMachine.\n\nSession: Starting session on Mon Dec 28 01:59:04 2026.\nInfo: Agent running with pid 3992.\n3992 6536 2026-12-28 01:59:08 057.164 AudioSystemUtilities: WARNING! Could not request card name.\nSession: Session started on Mon Dec 28 01:59:08 2026.\n",
        )]);
        let messages: Vec<&str> = entries
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert_eq!(messages.len(), 5, "{messages:?}");
        assert_eq!(messages[1], "Starting session on Mon Dec 28 01:59:04 2026.");
        assert_eq!(entries[1]["component"], "Session");
        assert_eq!(messages[4], "Session started on Mon Dec 28 01:59:08 2026.");
        assert!(!messages[3].contains("Session started"));
    }
}
