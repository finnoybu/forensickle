//! `database_logs`: the logs database servers keep themselves, where a
//! break-in to one shows: sign-ins refused and let in, the statements
//! run where the server is set to log them, and the server's starts,
//! stops and errors.
//!
//! MySQL and MariaDB: the error log (both write a time, a thread and a
//! level; MySQL adds a code and the part of the server), the general
//! query log (each connection and each statement) and the slow query
//! log (each statement that took longer than the server is set to
//! allow, with who ran it and what it cost). PostgreSQL: its server log
//! in the form it writes by default. MongoDB: its log of one JSON
//! object a line. Redis and Valkey: the server log.
//!
//! On Windows: MySQL's and MariaDB's logs in their data folders, named
//! for the computer, beside two binary files of MariaDB's with a log's
//! name that are passed over; PostgreSQL's in `data\log`, whose lines
//! its installer sets to begin with the time alone (`%t `), so that the
//! user is known only where the message names it.
//!
//! One entry for each record. A record is often one line; a statement
//! can run over many, and they are joined.
//!   line            the line the record starts on, from 1
//!   server          `mysql` (MariaDB too), `postgresql`, `mongodb` or
//!                   `redis` (Valkey too), from the folder
//!   log             for MySQL `error`, `general` or `slow`; `server`
//!                   for the others
//!   timestamp       UTC epoch ms, where the log gives a time that can
//!                   be placed: MySQL's own form, a slow query's
//!                   `SET timestamp`, MongoDB's, and PostgreSQL's where
//!                   its zone is UTC or an offset
//!   time_written    the time as written, which without a zone is the
//!                   server's local time. A line of MariaDB's query
//!                   logs with no time of its own has that of the last
//!                   line that had one
//!   level           as written (`Note`, `ERROR`, `FATAL`, `I`...); for
//!                   Redis, the word its mark stands for
//!   code            MySQL's error code (`MY-010116`), MongoDB's
//!                   message number
//!   component       the part of the server: MySQL's subsystem,
//!                   MongoDB's component, Redis's role letter
//!   pid, thread     the process; the connection or thread in it
//!   user, database, client, client_port
//!                   who, to what, from where
//!   command         of a general query log line: `Connect`, `Query`...
//!   statement       the statement run
//!   duration_ms, rows_sent, rows_examined
//!                   what a statement cost, where the log says
//!   message         the rest of the record
//!   details         what else the record gives, by the log's own names
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::ai_tools::written_time;
use crate::log_lines::{
    add_line, between, dated, detail, flush, host_port, put, read_log, Entry, Lines, NO_FORM,
};
use crate::mac_startup::{begin, file_name};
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
    "line",
    "server",
    "log",
    "timestamp",
    "time_written",
    "level",
    "code",
    "component",
    "pid",
    "thread",
    "user",
    "database",
    "client",
    "client_port",
    "command",
    "statement",
    "duration_ms",
    "rows_sent",
    "rows_examined",
    "message",
    "details",
    "error",
];

/// Files with a log's name that are not text: the DDL recovery log and
/// the transaction coordinator log.
const BINARY: &[&str] = &["ddl_recovery.log", "tc.log"];

fn server_of(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("mongo") {
        Some("mongodb")
    } else if lower.contains("postgres") || lower.contains("pgsql") {
        Some("postgresql")
    } else if lower.contains("redis") || lower.contains("valkey") {
        Some("redis")
    } else if lower.contains("mysql") || lower.contains("mariadb") {
        Some("mysql")
    } else {
        None
    }
}

fn unread(number: u64, text: &str, new: &dyn Fn(u64) -> Entry) -> Entry {
    let mut entry = new(number);
    put(&mut entry, "message", text);
    put(&mut entry, "error", NO_FORM);
    entry
}

/// `Access denied for user 'ada'@'192.0.2.7'`: who, and from where.
fn denied(text: &str, entry: &mut Entry) {
    let Some((_, rest)) = text.split_once("Access denied for user '") else {
        return;
    };
    let Some((user, rest)) = rest.split_once("'@'") else {
        return;
    };
    put(entry, "user", user);
    put(entry, "client", rest.split('\'').next().unwrap_or(""));
}

// ---------------------------------------------------------------- MySQL

struct Mysql {
    kind: Option<&'static str>,
    pending: Option<Entry>,
    /// Lines of the banner a query log starts with still to come.
    banner: u8,
    /// A slow query's record is in the lines that start with `#`.
    in_header: bool,
    /// The line that gives a slow query's own time has been read.
    set_seen: bool,
    /// The last time a line gave, as written and as UTC where it says.
    time: Option<String>,
    stamp: Option<i64>,
}

impl Mysql {
    fn new(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        let kind = if lower.contains("slow") {
            Some("slow")
        } else if lower.contains("error") || lower.contains(".err") {
            Some("error")
        } else {
            None
        };
        Mysql {
            kind,
            pending: None,
            banner: 0,
            in_header: false,
            set_seen: false,
            time: None,
            stamp: None,
        }
    }

    fn begin(&self, number: u64, new: &dyn Fn(u64) -> Entry) -> Entry {
        let mut entry = new(number);
        put(&mut entry, "log", self.kind);
        entry
    }

    fn timed(&self, entry: &mut Entry) {
        put(entry, "time_written", self.time.clone());
        put(entry, "timestamp", self.stamp);
    }
}

/// A line of the general query log: `261226 15:37:22\t     3
/// Connect\tada@localhost on shop`, the same with two tabs where the
/// time would be, or (MySQL 5.7 and later) with the time as
/// `2026-12-26T20:37:22.123456Z`. Gives the time if there is one, the
/// connection, the command and what it was given.
fn general(text: &str) -> Option<(Option<&str>, i64, &str, &str)> {
    let (time, rest) = match text.strip_prefix("\t\t") {
        Some(rest) => (None, rest),
        None => {
            let (time, rest) = text.split_once('\t')?;
            let bytes = time.as_bytes();
            let old =
                bytes.len() >= 14 && bytes[6] == b' ' && bytes[..6].iter().all(u8::is_ascii_digit);
            if !old && !dated(time) {
                return None;
            }
            (Some(time), rest)
        }
    };
    let rest = rest.trim_start_matches(' ');
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let thread = rest.get(..digits)?.parse().ok()?;
    let rest = rest[digits..].strip_prefix(' ')?;
    let (command, argument) = rest.split_once('\t').unwrap_or((rest, ""));
    let named = !command.is_empty()
        && command.len() <= 20
        && command.chars().all(|c| c.is_ascii_alphabetic() || c == ' ');
    named.then_some((time, thread, command, argument))
}

/// The start of an error log's record: its time, and the rest. The time
/// is `2026-12-26 15:37:22` (MariaDB, local), `2026-12-26T20:37:22.1Z`
/// (MySQL 5.7 and later) or `261226 15:37:22` (older).
fn error_start(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    if dated(text) {
        let end = text[19..].find(' ').map_or(text.len(), |at| at + 19);
        return Some((&text[..end], text[end..].trim_start()));
    }
    let old = bytes.len() >= 15
        && bytes[6] == b' '
        && bytes[9] == b':'
        && bytes[12] == b':'
        && bytes[..6].iter().all(u8::is_ascii_digit);
    old.then(|| (&text[..15], text[15..].trim_start()))
}

impl Mysql {
    fn error_record(&mut self, number: u64, time: &str, rest: &str, new: &dyn Fn(u64) -> Entry) {
        let mut entry = self.begin(number, new);
        put(&mut entry, "time_written", time);
        put(
            &mut entry,
            "timestamp",
            written_time(&time.replace(' ', "T")),
        );
        let mut rest = rest;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest[digits..].starts_with(' ') {
            put(&mut entry, "thread", rest[..digits].parse::<i64>().ok());
            rest = rest[digits..].trim_start();
        }
        // `[Level]`, then for MySQL `[MY-000000] [Subsystem]`.
        if let Some((level, after)) = rest.strip_prefix('[').and_then(|r| r.split_once("] ")) {
            if !level.is_empty() && level.chars().all(|c| c.is_ascii_alphabetic()) {
                put(&mut entry, "level", level);
                rest = after;
                if let Some((code, after)) =
                    rest.strip_prefix("[MY-").and_then(|r| r.split_once("] "))
                {
                    put(&mut entry, "code", format!("MY-{code}"));
                    rest = after;
                    if let Some((part, after)) =
                        rest.strip_prefix('[').and_then(|r| r.split_once("] "))
                    {
                        put(&mut entry, "component", part);
                        rest = after;
                    }
                }
            }
        }
        put(&mut entry, "message", rest);
        denied(rest, &mut entry);
        self.pending = Some(entry);
    }

    fn general_record(
        &mut self,
        number: u64,
        (time, thread, command, argument): (Option<&str>, i64, &str, &str),
        new: &dyn Fn(u64) -> Entry,
    ) {
        if let Some(time) = time {
            self.stamp = written_time(time);
            self.time = Some(time.to_string());
        }
        let mut entry = self.begin(number, new);
        self.timed(&mut entry);
        put(&mut entry, "thread", thread);
        put(&mut entry, "command", command);
        match command {
            "Query" | "Prepare" | "Execute" => put(&mut entry, "statement", argument),
            "Init DB" => put(&mut entry, "database", argument),
            "Connect" => {
                put(&mut entry, "message", argument);
                // `ada@localhost on shop using TCP/IP`
                if let Some((who, rest)) = argument.split_once(" on ") {
                    if let Some((user, host)) = who.rsplit_once('@') {
                        put(&mut entry, "user", user);
                        put(&mut entry, "client", host);
                    }
                    let database = rest.split(" using ").next().unwrap_or("").trim();
                    if !database.is_empty() {
                        put(&mut entry, "database", database);
                    }
                    if let Some((_, using)) = rest.split_once("using ") {
                        detail(&mut entry, "using", using);
                    }
                }
                denied(argument, &mut entry);
            }
            _ if argument.is_empty() => {}
            _ => put(&mut entry, "message", argument),
        }
        self.pending = Some(entry);
    }

    /// A line of a slow query's record that starts with `# `.
    fn slow_header(&mut self, body: &str) {
        if let Some(time) = body.strip_prefix("Time: ") {
            let time = time.trim();
            self.stamp = written_time(time);
            self.time = Some(time.to_string());
            if let Some(entry) = self.pending.as_mut() {
                put(entry, "time_written", time);
                put(entry, "timestamp", self.stamp);
            }
            return;
        }
        let Some(entry) = self.pending.as_mut() else {
            return;
        };
        if let Some(who) = body.strip_prefix("User@Host: ") {
            // `ada[ada] @ db1 [192.0.2.7]  Id:     8`
            let (user, rest) = who.split_once(" @ ").unwrap_or((who, ""));
            let name = user.split('[').next().unwrap_or("").trim();
            let name = if name.is_empty() {
                between(user, "[", "]").unwrap_or("")
            } else {
                name
            };
            put(entry, "user", name);
            let address = between(rest, "[", "]").unwrap_or("");
            let host = rest.split('[').next().unwrap_or("").trim();
            let client = if address.is_empty() { host } else { address };
            if !client.is_empty() {
                put(entry, "client", client);
            }
            if !address.is_empty() && !host.is_empty() {
                detail(entry, "host", host);
            }
            if let Some((_, id)) = rest.split_once("Id:") {
                put(entry, "thread", id.trim().parse::<i64>().ok());
            }
            return;
        }
        // `Query_time: 0.000055  Lock_time: 0.000000  Rows_sent: 0`
        let words: Vec<&str> = body.split_whitespace().collect();
        let mut at = 0;
        while at < words.len() {
            let Some(key) = words[at].strip_suffix(':') else {
                at += 1;
                continue;
            };
            let value = match words.get(at + 1) {
                Some(next) if !next.ends_with(':') => {
                    at += 1;
                    *next
                }
                _ => "",
            };
            at += 1;
            match key {
                "Thread_id" | "Id" => put(entry, "thread", value.parse::<i64>().ok()),
                "Schema" if !value.is_empty() => put(entry, "database", value),
                "Schema" => {}
                "Query_time" => put(
                    entry,
                    "duration_ms",
                    value
                        .parse::<f64>()
                        .ok()
                        .map(|seconds| (seconds * 1_000_000.0).round() / 1000.0),
                ),
                "Rows_sent" => put(entry, "rows_sent", value.parse::<i64>().ok()),
                "Rows_examined" => put(entry, "rows_examined", value.parse::<i64>().ok()),
                other => detail(entry, other, value),
            }
        }
    }

    fn slow_body(&mut self, text: &str) {
        let Some(entry) = self.pending.as_mut() else {
            return;
        };
        let has_statement = entry.get("statement").is_some_and(|s| !s.is_null());
        if !has_statement && !self.set_seen {
            if let Some(seconds) = between(text, "SET timestamp=", ";") {
                if let Ok(seconds) = seconds.trim().parse::<i64>() {
                    put(entry, "timestamp", seconds * 1000);
                    self.set_seen = true;
                    return;
                }
            }
        }
        if !has_statement && !self.set_seen {
            if let Some(database) = text.strip_prefix("use ") {
                put(
                    entry,
                    "database",
                    database.trim_end_matches(';').trim_matches('`'),
                );
                return;
            }
        }
        add_line(entry, "statement", text);
    }
}

impl Lines for Mysql {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        // The three lines a query log starts with each time the server
        // does: its version, its port and socket (`Tcp port:`; on Windows
        // `TCP Port:` and the named pipe), and column names.
        if text.ends_with("started with:") && text.contains("Version:") {
            flush(&mut self.pending, out);
            let mut entry = self.begin(number, new);
            put(&mut entry, "message", text);
            self.pending = Some(entry);
            self.banner = 2;
            self.in_header = false;
            return;
        }
        if self.banner > 0 {
            self.banner -= 1;
            if text.to_ascii_lowercase().starts_with("tcp port:")
                || (text.starts_with("Time") && text.contains("Command"))
            {
                if let Some(entry) = self.pending.as_mut() {
                    add_line(entry, "message", text);
                }
                return;
            }
            self.banner = 0;
        }
        if self.kind.is_none() {
            self.kind = if text.starts_with("# Time:") || text.starts_with("# User@Host:") {
                Some("slow")
            } else if general(text).is_some() {
                Some("general")
            } else if error_start(text).is_some() {
                Some("error")
            } else {
                None
            };
            if let Some(entry) = self.pending.as_mut() {
                put(entry, "log", self.kind);
            }
        }
        match self.kind {
            Some("slow") => {
                let header = text.starts_with("# ") && !text.starts_with("# administrator");
                if header {
                    if !self.in_header {
                        flush(&mut self.pending, out);
                        let mut entry = self.begin(number, new);
                        self.timed(&mut entry);
                        self.pending = Some(entry);
                        self.in_header = true;
                        self.set_seen = false;
                    }
                    self.slow_header(&text[2..]);
                } else if self.pending.is_some() {
                    self.in_header = false;
                    self.slow_body(text);
                } else {
                    out.push(unread(number, text, new));
                }
            }
            Some("general") => match general(text) {
                Some(record) => {
                    flush(&mut self.pending, out);
                    self.general_record(number, record, new);
                }
                None => match self.pending.as_mut() {
                    Some(entry) => {
                        let key = if entry.get("statement").is_some_and(|s| !s.is_null()) {
                            "statement"
                        } else {
                            "message"
                        };
                        add_line(entry, key, text);
                    }
                    None => out.push(unread(number, text, new)),
                },
            },
            _ => match error_start(text) {
                Some((time, rest)) => {
                    flush(&mut self.pending, out);
                    self.kind = Some("error");
                    self.error_record(number, time, rest, new);
                }
                None => match self.pending.as_mut() {
                    Some(entry) => add_line(entry, "message", text),
                    None => out.push(unread(number, text, new)),
                },
            },
        }
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        flush(&mut self.pending, out);
    }
}

// ----------------------------------------------------------- PostgreSQL

const POSTGRES_LEVELS: &[&str] = &[
    "LOG",
    "ERROR",
    "FATAL",
    "PANIC",
    "WARNING",
    "NOTICE",
    "INFO",
    "DETAIL",
    "HINT",
    "STATEMENT",
    "CONTEXT",
    "QUERY",
    "LOCATION",
    "DEBUG1",
    "DEBUG2",
    "DEBUG3",
    "DEBUG4",
    "DEBUG5",
    "DEBUG",
];

#[derive(Default)]
struct Postgres {
    pending: Option<Entry>,
}

/// `key=value` words of a connection line into their columns.
fn postgres_words(text: &str, entry: &mut Entry) {
    for word in text.split_whitespace() {
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        let value = value.trim_matches('"');
        match key {
            "host" => put(entry, "client", value),
            "port" => put(entry, "client_port", value.parse::<u64>().ok()),
            "user" => put(entry, "user", value),
            "database" => put(entry, "database", value),
            other => detail(entry, other, value),
        }
    }
}

fn postgres_message(level: &str, message: &str, entry: &mut Entry) {
    if level == "STATEMENT" {
        put(entry, "statement", message);
        return;
    }
    // A refused sign-in names who in its message, which is all there is
    // to go by where the line's prefix leaves the user out, as the one
    // PostgreSQL's installer for Windows sets (`%t `) does.
    if entry.get("user").is_none_or(Value::is_null) {
        if let Some((_, rest)) = message.split_once("authentication failed for user \"") {
            if let Some((user, _)) = rest.split_once('"') {
                put(entry, "user", user);
            }
        }
    }
    let (head, tail) = message.split_once(": ").unwrap_or((message, ""));
    match head {
        "statement" => put(entry, "statement", tail),
        "connection received" | "connection authorized" | "connection authenticated" => {
            postgres_words(tail, entry);
        }
        "disconnection" => {
            if let Some(rest) = tail.strip_prefix("session time: ") {
                let (time, rest) = rest.split_once(' ').unwrap_or((rest, ""));
                detail(entry, "session_time", time);
                postgres_words(rest, entry);
            }
        }
        "duration" => {
            // `duration: 1.234 ms  statement: select 1`
            let (number, rest) = tail.split_once(" ms").unwrap_or((tail, ""));
            put(entry, "duration_ms", number.trim().parse::<f64>().ok());
            if let Some((_, statement)) = rest.trim_start().split_once(": ") {
                put(entry, "statement", statement);
            }
        }
        head if ["execute ", "parse ", "bind "]
            .iter()
            .any(|kind| head.starts_with(kind)) =>
        {
            put(entry, "statement", tail);
        }
        _ => {}
    }
}

impl Lines for Postgres {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        if !dated(text) {
            // A line that goes on from the one before starts with a tab.
            match self.pending.as_mut() {
                Some(entry) => {
                    let more = text.strip_prefix('\t').unwrap_or(text);
                    add_line(entry, "message", more);
                    if entry.get("statement").is_some_and(|s| !s.is_null()) {
                        add_line(entry, "statement", more);
                    }
                }
                None => out.push(unread(number, text, new)),
            }
            return;
        }
        flush(&mut self.pending, out);
        let mut entry = new(number);
        put(&mut entry, "log", "server");
        // `2026-12-26 15:37:39.532 EST [113245] ada@shop LOG:  message`
        let (date, rest) = text.split_at(10);
        let rest = &rest[1..];
        let (time, rest) = rest.split_once(' ').unwrap_or((rest, ""));
        let (zone, rest) = match rest.split_once(' ') {
            Some((zone, after))
                if !zone.is_empty()
                    && !zone.starts_with('[')
                    && zone
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | ':')) =>
            {
                (zone, after)
            }
            _ => ("", rest),
        };
        // A zone's short name does not say how far it is from UTC: more
        // than one zone goes by `CST` or `IST`. Only UTC and an offset do.
        let stamp = match zone {
            "UTC" | "GMT" => written_time(&format!("{date}T{time}Z")),
            zone if zone.starts_with(['+', '-']) => written_time(&format!("{date}T{time}{zone}")),
            _ => None,
        };
        put(&mut entry, "timestamp", stamp);
        let written = format!("{date} {time} {zone}");
        put(&mut entry, "time_written", written.trim_end());
        let found = POSTGRES_LEVELS
            .iter()
            .filter_map(|level| {
                let mark = format!("{level}:  ");
                let at = if rest.starts_with(&mark) {
                    Some(0)
                } else {
                    rest.find(&format!(" {mark}")).map(|at| at + 1)
                };
                at.map(|at| (at, *level, mark.len()))
            })
            .min();
        let (prefix, message) = match found {
            Some((at, level, length)) => {
                put(&mut entry, "level", level);
                (&rest[..at], &rest[at + length..])
            }
            None => ("", rest),
        };
        let mut other = Vec::new();
        for word in prefix.split_whitespace() {
            let inner = word.strip_prefix('[').and_then(|w| w.strip_suffix(']'));
            let digits = inner.map(|i| i.split('-').next().unwrap_or(""));
            if let Some(pid) = digits.and_then(|d| d.parse::<i64>().ok()) {
                put(&mut entry, "pid", pid);
            } else if let Some((user, database)) = word.rsplit_once('@') {
                if user != "[unknown]" {
                    put(&mut entry, "user", user);
                }
                if database != "[unknown]" {
                    put(&mut entry, "database", database);
                }
            } else {
                other.push(word);
            }
        }
        if !other.is_empty() {
            detail(&mut entry, "prefix", other.join(" "));
        }
        put(&mut entry, "message", message);
        if let Some((_, level, _)) = found {
            postgres_message(level, message, &mut entry);
        }
        self.pending = Some(entry);
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        flush(&mut self.pending, out);
    }
}

// -------------------------------------------------------------- MongoDB

struct Mongo;

impl Lines for Mongo {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let read = serde_json::from_str::<Value>(text).ok();
        let Some(record) = read.as_ref().filter(|r| r.get("msg").is_some()) else {
            out.push(unread(number, text, new));
            return;
        };
        let mut entry = new(number);
        put(&mut entry, "log", "server");
        let text_of = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
        if let Some(time) = record.pointer("/t/$date").and_then(Value::as_str) {
            put(&mut entry, "time_written", time);
            put(&mut entry, "timestamp", written_time(time));
        }
        put(&mut entry, "level", text_of(record.get("s")));
        put(&mut entry, "component", text_of(record.get("c")));
        put(
            &mut entry,
            "code",
            record.get("id").cloned().unwrap_or(Value::Null),
        );
        put(&mut entry, "thread", text_of(record.get("ctx")));
        put(&mut entry, "message", text_of(record.get("msg")));
        if let Some(attr) = record.get("attr").filter(|a| a.is_object()) {
            let first = |keys: &[&str]| keys.iter().find_map(|key| text_of(attr.get(*key)));
            if let Some(remote) = first(&["remote", "client"]) {
                let (host, port) = host_port(&remote);
                put(&mut entry, "client", host);
                put(&mut entry, "client_port", port);
            }
            put(&mut entry, "user", first(&["user", "principalName"]));
            let space = first(&["ns", "namespace"]);
            let database = first(&["db", "authenticationDatabase"])
                .or_else(|| space.map(|s| s.split('.').next().unwrap_or("").to_string()));
            put(&mut entry, "database", database);
            let number = |key: &str| attr.get(key).filter(|v| v.is_number()).cloned();
            put(&mut entry, "duration_ms", number("durationMillis"));
            put(&mut entry, "rows_examined", number("docsExamined"));
            put(&mut entry, "rows_sent", number("nreturned"));
            if let Some(command) = attr.get("command") {
                put(&mut entry, "statement", command.to_string());
            }
            put(&mut entry, "details", attr.clone());
        }
        out.push(entry);
    }

    fn end(&mut self, _out: &mut Vec<Entry>) {}
}

// ---------------------------------------------------------------- Redis

#[derive(Default)]
struct Redis {
    pending: Option<Entry>,
}

/// `113888:M 26 Dec 2026 15:37:59.085 * message`, or the line a signal
/// writes: `113888:signal-handler (1798317482) message`.
fn redis_line(text: &str, entry: &mut Entry) -> bool {
    let Some((pid, rest)) = text.split_once(':') else {
        return false;
    };
    let Ok(pid) = pid.parse::<i64>() else {
        return false;
    };
    if let Some(rest) = rest.strip_prefix("signal-handler (") {
        let Some((seconds, message)) = rest.split_once(") ") else {
            return false;
        };
        put(entry, "pid", pid);
        put(entry, "component", "signal-handler");
        put(
            entry,
            "timestamp",
            seconds.parse::<i64>().ok().map(|s| s * 1000),
        );
        put(entry, "message", message);
        return true;
    }
    let mut words = rest.splitn(7, ' ');
    let role = words.next().unwrap_or("");
    let (day, month, year, clock) = (words.next(), words.next(), words.next(), words.next());
    let (Some(day), Some(month), Some(year), Some(clock)) = (day, month, year, clock) else {
        return false;
    };
    let shaped = role.len() == 1
        && day.parse::<u8>().is_ok()
        && year.len() == 4
        && year.parse::<u16>().is_ok()
        && clock.as_bytes().get(2) == Some(&b':');
    if !shaped {
        return false;
    }
    let level = match words.next().unwrap_or("") {
        "." => "debug",
        "-" => "verbose",
        "*" => "notice",
        "#" => "warning",
        _ => return false,
    };
    put(entry, "pid", pid);
    put(entry, "component", role);
    put(
        entry,
        "time_written",
        format!("{day} {month} {year} {clock}"),
    );
    put(entry, "level", level);
    put(entry, "message", words.next().unwrap_or(""));
    true
}

impl Lines for Redis {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let mut entry = new(number);
        put(&mut entry, "log", "server");
        if redis_line(text, &mut entry) {
            flush(&mut self.pending, out);
            self.pending = Some(entry);
        } else if let Some(held) = self.pending.as_mut() {
            // The picture Redis draws as it starts, and the like.
            add_line(held, "message", text);
        } else {
            out.push(unread(number, text, new));
        }
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        flush(&mut self.pending, out);
    }
}

pub struct DatabaseLogs;

impl Parser for DatabaseLogs {
    fn artifact_id(&self) -> &'static str {
        "database_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Macos, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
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

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        crate::drive_paths::with_slashes_each(sources, &[], sink, read_each)
    }
}

/// Reads each source, with any Windows path written with `/`.
fn read_each(
    sources: &[SourceFile],
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<Value, ParseError> {
    let (mut records, mut unread) = (0u64, 0u64);
    for source in sources {
        let Some(server) = server_of(&source.original_path) else {
            continue;
        };
        let name = file_name(&source.original_path);
        // MariaDB keeps two files of its own beside its logs in the data
        // folder on Windows, both of them binary: they are not logs.
        if BINARY.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        let new = |number: u64| {
            let mut entry = begin(source, FIELDS);
            put(&mut entry, "line", number);
            put(&mut entry, "server", server);
            entry
        };
        let lower = name.to_ascii_lowercase();
        if server == "postgresql" && (lower.contains(".csv") || lower.contains(".json")) {
            let mut entry = new(0);
            put(&mut entry, "line", Value::Null);
            put(
                &mut entry,
                "error",
                "PostgreSQL's logs in CSV and JSON form are not read",
            );
            sink(Value::Object(entry))?;
            continue;
        }
        let mut reader: Box<dyn Lines> = match server {
            "mysql" => Box::new(Mysql::new(name)),
            "postgresql" => Box::new(Postgres::default()),
            "mongodb" => Box::new(Mongo),
            _ => Box::new(Redis::default()),
        };
        let (read, failed) = read_log(source, reader.as_mut(), &new, sink)?;
        records += read;
        unread += failed;
    }
    Ok(json!({"records": records, "not_read": unread}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        DatabaseLogs.parse(&[source]).unwrap()
    }

    #[test]
    fn mariadbs_error_log_with_a_refused_sign_in() {
        let entries = read(
            "/var/log/mysql/error.log",
            "2026-03-04 09:10:11 0 [Note] /usr/sbin/mariadbd: ready for connections.\n\
             Version: '11.8.6-MariaDB'  socket: '/run/mysqld/mysqld.sock'  port: 3306\n\
             2026-03-04 09:10:15 32 [Warning] Access denied for user 'ada'@'192.0.2.7'\n",
        );
        assert_eq!(entries.len(), 2);
        let start = &entries[0];
        assert_eq!(start["server"], "mysql");
        assert_eq!(start["log"], "error");
        assert_eq!(start["line"], 1);
        assert_eq!(start["time_written"], "2026-03-04 09:10:11");
        assert_eq!(start["timestamp"], Value::Null);
        assert_eq!(start["thread"], 0);
        assert_eq!(start["level"], "Note");
        assert!(start["message"]
            .as_str()
            .unwrap()
            .ends_with("ready for connections.\nVersion: '11.8.6-MariaDB'  socket: '/run/mysqld/mysqld.sock'  port: 3306"));
        let refused = &entries[1];
        assert_eq!(refused["line"], 3);
        assert_eq!(refused["thread"], 32);
        assert_eq!(refused["level"], "Warning");
        assert_eq!(refused["user"], "ada");
        assert_eq!(refused["client"], "192.0.2.7");
        assert_eq!(refused["error"], Value::Null);
    }

    #[test]
    fn mysqls_error_log_has_a_time_in_utc_a_code_and_a_subsystem() {
        let entries = read(
            "/var/log/mysql/error.log",
            "2026-03-04T09:10:11.123456Z 0 [System] [MY-010116] [Server] /usr/sbin/mysqld (mysqld 8.4.0) starting as process 1\n\
             2026-03-04T09:10:12.000001Z 9 [Note] [MY-010926] [Server] Access denied for user 'ada'@'localhost' (using password: YES)\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["timestamp"], json!(1_772_615_411_123i64));
        assert_eq!(entries[0]["level"], "System");
        assert_eq!(entries[0]["code"], "MY-010116");
        assert_eq!(entries[0]["component"], "Server");
        assert!(entries[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("/usr/sbin/mysqld"));
        assert_eq!(entries[1]["thread"], 9);
        assert_eq!(entries[1]["user"], "ada");
        assert_eq!(entries[1]["client"], "localhost");
    }

    #[test]
    fn the_general_query_log_with_statements_over_several_lines() {
        let entries = read(
            "/var/log/mysql/mysql.log",
            "/usr/sbin/mariadbd, Version: 11.8.6-MariaDB (Ubuntu). started with:\n\
             Tcp port: 0  Unix socket: /run/mysqld/mysqld.sock\n\
             Time\t\t    Id Command\tArgument\n\
             260304  9:10:11\t     3 Connect\tada@db1 on shop using TCP/IP\n\
             \t\t     3 Query\tSELECT name\n  FROM customers\n  WHERE id = 7\n\
             \t\t     3 Init DB\tledger\n\
             \t\t     3 Quit\t\n\
             260304  9:10:12\t     4 Connect\tgrace@192.0.2.9 on  using TCP/IP\n\
             \t\t     4 Connect\tAccess denied for user 'grace'@'192.0.2.9' (using password: YES)\n",
        );
        assert_eq!(entries.len(), 7);
        assert!(entries[0]["message"]
            .as_str()
            .unwrap()
            .contains("started with:\nTcp port"));
        assert_eq!(entries[0]["log"], "general");
        let connect = &entries[1];
        assert_eq!(connect["log"], "general");
        assert_eq!(connect["line"], 4);
        assert_eq!(connect["time_written"], "260304  9:10:11");
        assert_eq!(connect["thread"], 3);
        assert_eq!(connect["command"], "Connect");
        assert_eq!(connect["user"], "ada");
        assert_eq!(connect["client"], "db1");
        assert_eq!(connect["database"], "shop");
        assert_eq!(connect["details"]["using"], "TCP/IP");
        let query = &entries[2];
        assert_eq!(query["command"], "Query");
        assert_eq!(
            query["statement"],
            "SELECT name\n  FROM customers\n  WHERE id = 7"
        );
        // A line with no time of its own has the last one given.
        assert_eq!(query["time_written"], "260304  9:10:11");
        assert_eq!(entries[3]["database"], "ledger");
        assert_eq!(entries[4]["command"], "Quit");
        assert_eq!(entries[5]["database"], Value::Null);
        let refused = &entries[6];
        assert_eq!(refused["time_written"], "260304  9:10:12");
        assert_eq!(refused["user"], "grace");
        assert_eq!(refused["client"], "192.0.2.9");
        assert!(entries.iter().all(|e| e["error"].is_null()));
    }

    #[test]
    fn mysqls_general_query_log_has_a_time_on_every_line() {
        let entries = read(
            "/var/log/mysql/query.log",
            "2026-03-04T09:10:11.123456Z\t    8 Connect\tada@localhost on  using Socket\n\
             2026-03-04T09:10:11.223456Z\t    8 Query\tselect 1\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["log"], "general");
        assert_eq!(entries[1]["timestamp"], json!(1_772_615_411_223i64));
        assert_eq!(entries[1]["statement"], "select 1");
        assert_eq!(entries[1]["thread"], 8);
    }

    #[test]
    fn the_slow_query_log_with_what_each_statement_cost() {
        let entries = read(
            "/var/log/mysql/mariadb-slow.log",
            "# Time: 260304  9:10:11\n\
             # User@Host: ada[ada] @ db1 [192.0.2.7]\n\
             # Thread_id: 31  Schema: shop  QC_hit: No\n\
             # Query_time: 1.000255  Lock_time: 0.000206  Rows_sent: 3  Rows_examined: 4000\n\
             # Rows_affected: 0  Bytes_sent: 130\n\
             use `shop`;\n\
             SET timestamp=1772615411;\n\
             SELECT *\n  FROM customers;\n\
             # User@Host: root[root] @ localhost []\n\
             # Thread_id: 32  Schema:   QC_hit: No\n\
             # Query_time: 0.000055  Lock_time: 0.000000  Rows_sent: 0  Rows_examined: 0\n\
             SET timestamp=1772615412;\n\
             SET timestamp=5;\n",
        );
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["log"], "slow");
        assert_eq!(first["line"], 1);
        assert_eq!(first["time_written"], "260304  9:10:11");
        assert_eq!(first["timestamp"], json!(1_772_615_411_000i64));
        assert_eq!(first["user"], "ada");
        assert_eq!(first["client"], "192.0.2.7");
        assert_eq!(first["details"]["host"], "db1");
        assert_eq!(first["thread"], 31);
        assert_eq!(first["database"], "shop");
        assert_eq!(first["duration_ms"], json!(1000.255));
        assert_eq!(first["rows_sent"], 3);
        assert_eq!(first["rows_examined"], 4000);
        assert_eq!(first["details"]["Lock_time"], "0.000206");
        assert_eq!(first["details"]["QC_hit"], "No");
        assert_eq!(first["statement"], "SELECT *\n  FROM customers;");
        let second = &entries[1];
        assert_eq!(second["line"], 10);
        assert_eq!(second["client"], "localhost");
        assert_eq!(second["database"], Value::Null);
        assert_eq!(second["timestamp"], json!(1_772_615_412_000i64));
        // A statement that sets the time is a statement like any other.
        assert_eq!(second["statement"], "SET timestamp=5;");
        assert_eq!(second["duration_ms"], json!(0.055));
    }

    #[test]
    fn mysqls_slow_query_log_gives_the_thread_beside_the_host() {
        let entries = read(
            "/var/log/mysql/slow.log",
            "# Time: 2026-03-04T09:10:11.123456Z\n\
             # User@Host: ada[ada] @ localhost []  Id:     8\n\
             # Query_time: 0.500000  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 0\n\
             SET timestamp=1772615411;\n\
             select sleep(0.5);\n",
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["thread"], 8);
        assert_eq!(entries[0]["time_written"], "2026-03-04T09:10:11.123456Z");
        assert_eq!(entries[0]["duration_ms"], json!(500.0));
        assert_eq!(entries[0]["statement"], "select sleep(0.5);");
    }

    #[test]
    fn postgresqls_log_with_connections_statements_and_refusals() {
        let entries = read(
            "/var/log/postgresql/postgresql-18-main.log",
            "2026-03-04 09:10:11.532 EST [4001] LOG:  database system is ready to accept connections\n\
             2026-03-04 09:10:12.001 EST [4010] [unknown]@[unknown] LOG:  connection received: host=192.0.2.7 port=40216\n\
             2026-03-04 09:10:12.002 EST [4010] ada@shop LOG:  connection authorized: user=ada database=shop application_name=psql\n\
             2026-03-04 09:10:12.003 EST [4010] ada@shop LOG:  statement: SELECT *\n\
             \tFROM no_such_table;\n\
             2026-03-04 09:10:12.004 EST [4010] ada@shop ERROR:  relation \"no_such_table\" does not exist at character 15\n\
             2026-03-04 09:10:12.004 EST [4010] ada@shop STATEMENT:  SELECT * FROM no_such_table;\n\
             2026-03-04 09:10:12.005 EST [4010] ada@shop LOG:  duration: 12.5 ms  statement: SELECT 1\n\
             2026-03-04 09:10:12.006 EST [4010] ada@shop LOG:  disconnection: session time: 0:00:01.018 user=ada database=shop host=192.0.2.7 port=40216\n\
             2026-03-04 09:10:13.560 EST [4011] grace@shop FATAL:  password authentication failed for user \"grace\"\n\
             2026-03-04 09:10:13.560 EST [4011] grace@shop DETAIL:  Role \"grace\" does not exist.\n\
             \tConnection matched file \"/etc/postgresql/18/main/pg_hba.conf\" line 125\n",
        );
        assert_eq!(entries.len(), 10);
        assert_eq!(entries[0]["server"], "postgresql");
        assert_eq!(entries[0]["pid"], 4001);
        assert_eq!(entries[0]["level"], "LOG");
        assert_eq!(entries[0]["time_written"], "2026-03-04 09:10:11.532 EST");
        // `EST` does not say how far from UTC it is.
        assert_eq!(entries[0]["timestamp"], Value::Null);
        assert_eq!(entries[1]["client"], "192.0.2.7");
        assert_eq!(entries[1]["client_port"], 40216);
        assert_eq!(entries[1]["user"], Value::Null);
        assert_eq!(entries[2]["user"], "ada");
        assert_eq!(entries[2]["database"], "shop");
        assert_eq!(entries[2]["details"]["application_name"], "psql");
        assert_eq!(entries[3]["statement"], "SELECT *\nFROM no_such_table;");
        assert_eq!(entries[3]["line"], 4);
        assert_eq!(entries[4]["level"], "ERROR");
        assert_eq!(entries[4]["line"], 6);
        assert_eq!(entries[5]["level"], "STATEMENT");
        assert_eq!(entries[5]["statement"], "SELECT * FROM no_such_table;");
        assert_eq!(entries[6]["duration_ms"], json!(12.5));
        assert_eq!(entries[6]["statement"], "SELECT 1");
        assert_eq!(entries[7]["details"]["session_time"], "0:00:01.018");
        assert_eq!(entries[7]["client"], "192.0.2.7");
        assert_eq!(entries[8]["level"], "FATAL");
        assert_eq!(entries[8]["user"], "grace");
        assert!(entries[9]["message"]
            .as_str()
            .unwrap()
            .contains("\nConnection matched file"));
        assert!(entries.iter().all(|e| e["error"].is_null()));
    }

    #[test]
    fn postgresqls_time_is_placed_where_its_zone_says_how_far_from_utc() {
        let entries = read(
            "/var/log/postgresql/postgresql-18-main.log",
            "2026-03-04 09:10:11.532 UTC [4001] LOG:  one\n\
             2026-03-04 09:10:11.532 +01 [4001] LOG:  two\n\
             2026-03-04 09:10:11 UTC [4001] LOG:  three\n",
        );
        assert_eq!(entries[0]["timestamp"], json!(1_772_615_411_532i64));
        assert_eq!(entries[1]["timestamp"], json!(1_772_611_811_532i64));
        assert_eq!(entries[2]["timestamp"], json!(1_772_615_411_000i64));
        assert_eq!(entries[2]["message"], "three");
    }

    #[test]
    fn postgresqls_other_forms_are_said_not_to_be_read() {
        let entries = read("/var/log/postgresql/postgresql.csv", "a,b,c\n");
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("CSV"));
    }

    #[test]
    fn mongodbs_log_of_one_object_a_line() {
        let entries = read(
            "/var/log/mongodb/mongod.log",
            concat!(
                r#"{"t":{"$date":"2026-03-04T09:10:11.711-05:00"},"s":"I",  "c":"NETWORK",  "id":22943,   "ctx":"listener","msg":"Connection accepted","attr":{"remote":"192.0.2.7:42548","connectionId":6}}"#,
                "\n",
                r#"{"t":{"$date":"2026-03-04T09:10:11.719-05:00"},"s":"I",  "c":"ACCESS",   "id":5286307, "ctx":"conn7","msg":"Failed to authenticate","attr":{"client":"192.0.2.7:42552","mechanism":"SCRAM-SHA-256","user":"ada","db":"admin","error":"UserNotFound"}}"#,
                "\n",
                r#"{"t":{"$date":"2026-03-04T09:10:12.000-05:00"},"s":"I",  "c":"COMMAND",  "id":51803,   "ctx":"conn8","msg":"Slow query","attr":{"type":"command","ns":"shop.customers","command":{"find":"customers","filter":{}},"docsExamined":4000,"nreturned":3,"durationMillis":250}}"#,
                "\n",
                "not an object\n",
            ),
        );
        assert_eq!(entries.len(), 4);
        let accepted = &entries[0];
        assert_eq!(accepted["server"], "mongodb");
        assert_eq!(accepted["timestamp"], json!(1_772_633_411_711i64));
        assert_eq!(accepted["time_written"], "2026-03-04T09:10:11.711-05:00");
        assert_eq!(accepted["level"], "I");
        assert_eq!(accepted["component"], "NETWORK");
        assert_eq!(accepted["code"], 22943);
        assert_eq!(accepted["thread"], "listener");
        assert_eq!(accepted["message"], "Connection accepted");
        assert_eq!(accepted["client"], "192.0.2.7");
        assert_eq!(accepted["client_port"], 42548);
        assert_eq!(accepted["details"]["connectionId"], 6);
        let refused = &entries[1];
        assert_eq!(refused["user"], "ada");
        assert_eq!(refused["database"], "admin");
        assert_eq!(refused["client_port"], 42552);
        assert_eq!(refused["details"]["error"], "UserNotFound");
        let slow = &entries[2];
        assert_eq!(slow["database"], "shop");
        assert_eq!(slow["duration_ms"], 250);
        assert_eq!(slow["rows_examined"], 4000);
        assert_eq!(slow["rows_sent"], 3);
        let command: Value = serde_json::from_str(slow["statement"].as_str().unwrap()).unwrap();
        assert_eq!(command, json!({"find": "customers", "filter": {}}));
        assert_eq!(entries[3]["message"], "not an object");
        assert_eq!(entries[3]["error"], NO_FORM);
    }

    #[test]
    fn rediss_log_with_the_line_a_signal_writes() {
        let entries = read(
            "/var/log/redis/redis-server.log",
            "4001:C 04 Mar 2026 09:10:11.085 # WARNING Memory overcommit must be enabled!\n\
             4001:M 04 Mar 2026 09:10:11.086 * Ready to accept connections tcp\n\
             4001:signal-handler (1772615500) Received SIGTERM scheduling shutdown...\n\
             4001:M 04 Mar 2026 09:11:40.701 * User requested shutdown...\n\
             a line with no start\n",
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["server"], "redis");
        assert_eq!(entries[0]["pid"], 4001);
        assert_eq!(entries[0]["component"], "C");
        assert_eq!(entries[0]["level"], "warning");
        assert_eq!(entries[0]["time_written"], "04 Mar 2026 09:10:11.085");
        assert_eq!(entries[0]["timestamp"], Value::Null);
        assert_eq!(entries[1]["level"], "notice");
        assert_eq!(entries[1]["message"], "Ready to accept connections tcp");
        assert_eq!(entries[2]["component"], "signal-handler");
        assert_eq!(entries[2]["timestamp"], json!(1_772_615_500_000i64));
        assert_eq!(
            entries[2]["message"],
            "Received SIGTERM scheduling shutdown..."
        );
        assert_eq!(
            entries[3]["message"],
            "User requested shutdown...\na line with no start"
        );
    }

    #[test]
    fn the_logs_where_windows_keeps_them() {
        let mysql = read(
            r"C:\ProgramData\MySQL\MySQL Server 8.4\Data\LAB-PC.err",
            "2026-12-28T12:51:32.891020Z 0 [System] [MY-010931] [Server] ready for connections. Version: '8.4.13'  port: 3306\n",
        );
        assert_eq!(
            mysql[0]["path"],
            r"C:\ProgramData\MySQL\MySQL Server 8.4\Data\LAB-PC.err"
        );
        assert_eq!(mysql[0]["server"], "mysql");
        assert_eq!(mysql[0]["log"], "error");
        assert_eq!(mysql[0]["code"], "MY-010931");
        let mariadb = read(
            r"C:\Program Files\MariaDB 13.1\data\LAB-PC.err",
            "2026-12-28 12:52:50 6 [Warning] Access denied for user 'intruder'@'localhost' (using password: YES)\n",
        );
        assert_eq!(mariadb[0]["user"], "intruder");
        assert_eq!(mariadb[0]["client"], "localhost");
        let slow = read(
            r"C:\Program Files\MariaDB 13.1\data\LAB-PC-slow.log",
            "C:\\Program Files\\MariaDB 13.1\\bin\\mysqld.exe, Version: 13.1.2-MariaDB (MariaDB Server). started with:\n\
             TCP Port: 3307, Named Pipe: MySQL\n\
             Time\t\t    Id Command\tArgument\n\
             # Time: 261228 12:52:18\n\
             # User@Host: root[root] @ localhost [192.0.2.7]\n\
             # Thread_id: 5  Schema:   QC_hit: No\n\
             # Query_time: 1.202709  Lock_time: 0.000000  Rows_sent: 1  Rows_examined: 0\n\
             SET timestamp=1798462338;\n\
             SELECT SLEEP(1.2);\n",
        );
        assert_eq!(slow.len(), 2);
        assert!(slow[0]["message"]
            .as_str()
            .unwrap()
            .contains("\nTCP Port: 3307, Named Pipe: MySQL\nTime"));
        assert_eq!(slow[1]["log"], "slow");
        assert_eq!(slow[1]["statement"], "SELECT SLEEP(1.2);");
        assert_eq!(slow[1]["client"], "192.0.2.7");
        assert!(slow.iter().all(|e| e["error"].is_null()));
        // MariaDB's binary files beside its logs are left alone.
        assert!(read(
            r"C:\Program Files\MariaDB 13.1\data\ddl_recovery.log",
            "\u{0}\u{1}x"
        )
        .is_empty());
        assert!(read(r"C:\Program Files\MariaDB 13.1\data\tc.log", "\u{0}\u{1}x").is_empty());
        // The form PostgreSQL's installer for Windows sets: `%t `.
        let postgres = read(
            r"C:\Program Files\PostgreSQL\17\data\log\postgresql-2026-12-28_124947.log",
            "2026-12-28 12:52:21 UTC FATAL:  password authentication failed for user \"intruder\"\n\
             2026-12-28 12:52:21 UTC DETAIL:  Role \"intruder\" does not exist.\n",
        );
        assert_eq!(postgres[0]["server"], "postgresql");
        assert_eq!(postgres[0]["level"], "FATAL");
        assert_eq!(postgres[0]["user"], "intruder");
        assert_eq!(postgres[0]["timestamp"], json!(1_798_462_341_000i64));
        assert_eq!(postgres[1]["level"], "DETAIL");
    }

    #[test]
    fn a_log_compressed_with_gzip_is_read_the_same() {
        use std::io::Write;
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        packed
            .write_all(b"4001:M 04 Mar 2026 09:10:11.086 * Ready to accept connections tcp\n")
            .unwrap();
        let source = SourceFile::from_bytes(
            "/var/log/redis/redis-server.log.1.gz",
            packed.finish().unwrap(),
        );
        let entries = DatabaseLogs.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["level"], "notice");
    }
}
