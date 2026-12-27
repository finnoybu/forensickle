//! What other programs than the shell remember of what was typed into them
//! and opened with them (`program_histories`), and the desktop's list of
//! recently used files (`recently_used`). Where a shell's history has been
//! cleared or never kept, these are often what is left of the commands a
//! person ran: the statements sent to a database, the lines typed into
//! Python, the files opened and edited in vim.
//!
//! `program_histories`, by `program`:
//!   `vim`        `~/.viminfo`: by `record`, the `command`s, `search`es,
//!                `expression`s, `input` lines and `debug` lines typed,
//!                each with its `time` (Vim 8 on); the text of each
//!                `register` (`mark` is its name, `register_type`
//!                `LINE`, `CHAR` or `BLOCK`); the `file_mark`s (`'0` is
//!                where the last file edited was left) and the `jump`s
//!                between files, each with `target_path`, `line_number`,
//!                `column` and `time`; the marks set in each file
//!                (`file_mark` too, with the time the file was last
//!                edited, from its `*` line); the last `search_pattern`,
//!                `substitute_pattern` and `replacement`; the `buffer`
//!                list where kept. Anything else is `other`
//!   `neovim`     `main.shada` (under `~/.local/state/nvim/shada`, or
//!                `~/.local/share` before Neovim 0.8), read item by item:
//!                the same records as vim's, each with the `time` it was
//!                written, and besides them the `change` list, the
//!                `variable`s kept (`text` is `NAME = value`) and the
//!                `header` (which Neovim wrote it). `line` is the item's
//!                number in the file. A file cut short gives what came
//!                before, and an entry with the `error`
//!   `python`, `sqlite3`, `psql`, `mysql`, `mariadb`, `node`, `redis-cli`,
//!   `valkey-cli`: a `command` for each entry. None of these keep times.
//!                MySQL's and MariaDB's files, written by libedit, escape
//!                characters (`\040` is a space) and are given unescaped;
//!                psql's marks a newline in a statement with a byte 1,
//!                given as a newline. Node's is newest first; the others
//!                are oldest first
//!   `php`, `irb`, `mongosh` (and `mongo`, the shell before it): a
//!                `command` for each entry, with no times. mongosh's is
//!                newest first
//!   `nano`       `search_history` (under `~/.local/share/nano`, or
//!                `~/.nano` before nano 2.9): each text that was
//!                `search`ed for, each `replacement`, and each `command`
//!                run from inside the editor; and `filepos_history`,
//!                a `file_mark` for each file with where the cursor was
//!                left in it (`target_path`, `line_number`, `column`).
//!                nano keeps both only where its settings say to
//!   `wget`       `~/.wget-hsts`: a `site` that told wget to use only
//!                HTTPS: `host`, `port` (0 is the usual one),
//!                `include_subdomains`, `time` (when it was first seen)
//!                and `expires`. A site in it is one wget reached
//! Each entry has its `line` in the file. A path in vim's files beginning
//! `~/` is given in `target_path` from the folder the file is in, which is
//! the person's home; `text` has it as written. Where `target_path` is
//! given, the file is looked up where the agent runs (`on_disk_*`).
//!
//! `recently_used`: `~/.local/share/recently-used.xbel`, which GTK
//! programs write to when a file is opened or saved: an entry for each
//! file and each program that used it: `uri`, `target_path` (for a local
//! file), `title`, `description`, `mime_type`, when it was `added`,
//! `modified` and `visited`, the `application`, the command it is run with
//! (`application_exec`), how many times it used the file
//! (`application_count`) and when last (`application_time`), the
//! `groups`, and `private` (shown only to the programs that added it).
//! A file in the list that is no longer there is a lead in itself; the
//! file is looked up where the agent runs.
//!
//! Times are UTC epoch ms.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::USER_FILE_HASH_LIMIT;
use crate::mac_startup::{begin, file_name};
use crate::{blank_on_disk, Endpoint, OnDisk, ParseError, Parser, SourceFile};

const LOOKUP: [OnDisk; 1] = [OnDisk {
    prefix: "on_disk",
    path: "target_path",
    modified: None,
    size: None,
    sha1: None,
    packages: false,
    hash_limit: Some(USER_FILE_HASH_LIMIT),
    size_low_32: false,
}];

const ON_DISK: [&str; 10] = [
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
];

const HISTORY_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "program",
    "record",
    "line",
    "time",
    "text",
    "target_path",
    "line_number",
    "column",
    "mark",
    "register_type",
    "host",
    "port",
    "include_subdomains",
    "expires",
    ON_DISK[0],
    ON_DISK[1],
    ON_DISK[2],
    ON_DISK[3],
    ON_DISK[4],
    ON_DISK[5],
    ON_DISK[6],
    ON_DISK[7],
    ON_DISK[8],
    ON_DISK[9],
    "error",
];

const RECENT_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "uri",
    "target_path",
    "title",
    "description",
    "mime_type",
    "added",
    "modified",
    "visited",
    "application",
    "application_exec",
    "application_count",
    "application_time",
    "groups",
    "private",
    ON_DISK[0],
    ON_DISK[1],
    ON_DISK[2],
    ON_DISK[3],
    ON_DISK[4],
    ON_DISK[5],
    ON_DISK[6],
    ON_DISK[7],
    ON_DISK[8],
    ON_DISK[9],
    "error",
];

fn start(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = begin(source, fields);
    blank_on_disk(&mut entry);
    entry
}

fn text_of(source: &SourceFile) -> Result<Result<String, String>, ParseError> {
    crate::linux_packages::plain_text(source)
}

/// The folder a file is in, which for these is the person's home.
fn home(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

pub struct ProgramHistories;

impl Parser for ProgramHistories {
    fn artifact_id(&self) -> &'static str {
        "program_histories"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        HISTORY_FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &LOOKUP,
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &["target_path"], histories)
    }
}

fn histories(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for source in sources {
        let program = program(&source.original_path);
        let new = |record: &str, line: usize| {
            let mut entry = start(source, HISTORY_FIELDS);
            entry.insert("program".into(), json!(program));
            entry.insert("record".into(), json!(record));
            entry.insert("line".into(), json!(line));
            entry
        };
        if program == "neovim" {
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            shada(&bytes, nvim_home(&source.original_path), &new, &mut entries);
            continue;
        }
        let text = match text_of(source)? {
            Ok(text) => text,
            Err(why) => {
                let mut entry = new("error", 0);
                entry.insert("line".into(), Value::Null);
                entry.insert("record".into(), Value::Null);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
                continue;
            }
        };
        match program {
            "vim" => vim(&text, home(&source.original_path), &new, &mut entries),
            "wget" => wget(&text, &new, &mut entries),
            "nano" => nano(
                &text,
                file_name(&source.original_path) == "filepos_history",
                &new,
                &mut entries,
            ),
            _ => commands(program, &text, &new, &mut entries),
        }
    }
    Ok(entries)
}

/// Which program wrote a file, by its name.
fn program(path: &str) -> &'static str {
    match file_name(path) {
        // Vim built for Windows names its file `_viminfo`; PostgreSQL's
        // client there keeps `psql_history` in its own folder.
        ".viminfo" | "viminfo" | "_viminfo" => "vim",
        ".python_history" => "python",
        ".sqlite_history" => "sqlite3",
        ".psql_history" | "psql_history" => "psql",
        ".mysql_history" => "mysql",
        ".mariadb_history" => "mariadb",
        ".node_repl_history" => "node",
        ".rediscli_history" => "redis-cli",
        ".valkeycli_history" => "valkey-cli",
        ".wget-hsts" => "wget",
        ".php_history" => "php",
        ".irb_history" => "irb",
        "history" if path.ends_with("/irb/history") => "irb",
        "mongosh_repl_history" => "mongosh",
        ".dbshell" => "mongo",
        "search_history" | "filepos_history" | ".nano_history"
            if path.contains("/nano/") || path.contains("/.nano") =>
        {
            "nano"
        }
        name if name.ends_with(".shada") => "neovim",
        _ => "other",
    }
}

/// libedit's escapes, as MySQL's history is written: `\040` and the like
/// for a character by its octal number, `\\` for a backslash.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' {
            let digits = &bytes[at + 1..(at + 4).min(bytes.len())];
            if digits.len() == 3 && digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                let value = digits
                    .iter()
                    .fold(0u32, |sum, digit| sum * 8 + u32::from(digit - b'0'));
                if let Ok(byte) = u8::try_from(value) {
                    out.push(byte);
                    at += 4;
                    continue;
                }
            }
            if bytes.get(at + 1) == Some(&b'\\') {
                out.push(b'\\');
                at += 2;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A file of one command to a line.
fn commands(
    program: &str,
    text: &str,
    new: &dyn Fn(&str, usize) -> Map<String, Value>,
    entries: &mut Vec<Value>,
) {
    let libedit = text.starts_with("_HiStOrY_V2_");
    for (at, line) in text.lines().enumerate() {
        if line.is_empty() || (libedit && at == 0) {
            continue;
        }
        let said = if libedit {
            unescape(line)
        } else if program == "psql" {
            line.replace('\u{1}', "\n")
        } else {
            line.to_string()
        };
        let mut entry = new("command", at + 1);
        entry.insert("text".into(), json!(said));
        entries.push(Value::Object(entry));
    }
}

/// nano's two files. The history holds what was searched for, then what
/// it was replaced with, then the commands run from inside the editor,
/// with an empty line between the three. The other holds where the
/// cursor was left in each file: the path, the line and the column.
fn nano(
    text: &str,
    positions: bool,
    new: &dyn Fn(&str, usize) -> Map<String, Value>,
    entries: &mut Vec<Value>,
) {
    let mut part = 0;
    for (at, line) in text.lines().enumerate() {
        if positions {
            let mut words = line.rsplitn(3, ' ');
            let (column, row, path) = (words.next(), words.next(), words.next());
            let number = |word: Option<&str>| word.and_then(|word| word.parse::<i64>().ok());
            let mut entry = new("file_mark", at + 1);
            entry.insert("text".into(), json!(line));
            match (path, number(row), number(column)) {
                (Some(path), Some(row), Some(column)) => {
                    entry.insert("target_path".into(), json!(path));
                    entry.insert("line_number".into(), json!(row));
                    entry.insert("column".into(), json!(column));
                }
                _ => {
                    entry.insert(
                        "error".into(),
                        json!("not read: not a path, a line and a column"),
                    );
                }
            }
            entries.push(Value::Object(entry));
        } else if line.is_empty() {
            part += 1;
        } else {
            let record = ["search", "replacement", "command"]
                .get(part)
                .copied()
                .unwrap_or("other");
            let mut entry = new(record, at + 1);
            entry.insert("text".into(), json!(line));
            entries.push(Value::Object(entry));
        }
    }
}

/// wget's list of sites that asked for HTTPS only.
fn wget(text: &str, new: &dyn Fn(&str, usize) -> Map<String, Value>, entries: &mut Vec<Value>) {
    for (at, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        let number = |index: usize| parts.get(index).and_then(|p| p.trim().parse::<i64>().ok());
        let mut entry = new("site", at + 1);
        entry.insert("text".into(), json!(line));
        if parts.len() < 5 {
            entry.insert("error".into(), json!("not read: fewer than five parts"));
        }
        entry.insert("host".into(), json!(parts.first()));
        entry.insert("port".into(), json!(number(1)));
        entry.insert(
            "include_subdomains".into(),
            json!(number(2).map(|n| n != 0)),
        );
        let created = number(3);
        entry.insert("time".into(), json!(created.map(|s| s * 1000)));
        entry.insert(
            "expires".into(),
            json!(created.zip(number(4)).map(|(c, age)| (c + age) * 1000)),
        );
        entries.push(Value::Object(entry));
    }
}

// ------------------------------------------------------------------ vim

/// A path vim wrote, made whole: `~/` is the home the file is in (`~\`
/// as Vim built for Windows writes it). Where the home is on a Windows
/// drive, a path that begins with a drive's letter as a folder (`/d/lab`)
/// is the Vim that comes with Git for Windows naming that drive, and is
/// given as the path on it.
fn vim_path(home: &str, written: &str) -> String {
    let rest = written
        .strip_prefix("~/")
        .or_else(|| written.strip_prefix("~\\"));
    if let Some(rest) = rest.filter(|_| !home.is_empty()) {
        return format!("{home}/{rest}");
    }
    let bytes = written.as_bytes();
    let on_windows = home.as_bytes().get(1) == Some(&b':');
    if on_windows
        && bytes.len() > 2
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b'/'
    {
        return format!("{}:{}", written[1..2].to_ascii_uppercase(), &written[2..]);
    }
    written.to_string()
}

/// A string in one of vim's `|` lines: `"text"` with `\"` and `\\`.
fn quoted(text: &str) -> Option<String> {
    let inner = text.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?),
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    Some(out)
}

/// The parts of a `|` line: numbers, and strings in quotes (which may hold
/// commas).
fn bar_parts(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = line.trim_start_matches('|');
    loop {
        if rest.starts_with('"') {
            let value = quoted(rest).unwrap_or_default();
            // Past the closing quote.
            let mut escaped = false;
            let mut end = rest.len();
            for (index, c) in rest.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    end = index + 1;
                    break;
                }
            }
            parts.push(value);
            rest = &rest[end..];
            match rest.strip_prefix(',') {
                Some(next) => rest = next,
                None => break,
            }
        } else {
            match rest.split_once(',') {
                Some((part, next)) => {
                    parts.push(part.to_string());
                    rest = next;
                }
                None => {
                    parts.push(rest.to_string());
                    break;
                }
            }
        }
    }
    parts
}

const HISTORY_SECTIONS: [(&str, &str); 5] = [
    ("# Command Line History", "command"),
    ("# Search String History", "search"),
    ("# Expression History", "expression"),
    ("# Input Line History", "input"),
    ("# Debug Line History", "debug"),
];

fn vim(
    text: &str,
    home: &str,
    new: &dyn Fn(&str, usize) -> Map<String, Value>,
    entries: &mut Vec<Value>,
) {
    let mut section = "";
    // The marks within one file: its path, and the time from its `*` line.
    let mut in_file: Option<(String, Option<i64>)> = None;
    let mut last: Option<usize> = None;
    for (at, line) in text.lines().enumerate() {
        let number = at + 1;
        if line.starts_with('#') {
            section = HISTORY_SECTIONS
                .iter()
                .find(|(header, _)| line.starts_with(header))
                .map(|(_, record)| *record)
                .unwrap_or(match line {
                    l if l.starts_with("# Registers") => "register",
                    l if l.starts_with("# File marks") => "file_mark",
                    l if l.starts_with("# Jumplist") => "jump",
                    l if l.starts_with("# History of marks within files") => "in_file",
                    l if l.starts_with("# Buffer list") => "buffer",
                    _ => "",
                });
            last = None;
            in_file = None;
            continue;
        }
        if line.trim().is_empty() || line == "|1,4" || line.starts_with("*encoding=") {
            continue;
        }
        if let Some(rest) = line.strip_prefix('|') {
            // What vim 8 on adds to the line before: its time, and the text
            // as written.
            if rest.starts_with('<') {
                continue;
            }
            let parts = bar_parts(line);
            let Some(index) = last else {
                // A line of its own, which no line before it explains.
                if parts.first().is_some_and(|kind| kind != "1") {
                    let mut entry = new("other", number);
                    entry.insert("text".into(), json!(line));
                    entries.push(Value::Object(entry));
                }
                continue;
            };
            let time_at = match parts.first().map(String::as_str) {
                Some("2") => 2,
                Some("3") => 6,
                Some("4") => 4,
                _ => continue,
            };
            let time = parts.get(time_at).and_then(|t| t.parse::<i64>().ok());
            if let Some(entry) = entries.get_mut(index) {
                entry["time"] = json!(time.filter(|t| *t > 0).map(|t| t * 1000));
                if parts[0] == "2" {
                    if let Some(said) = parts.get(4) {
                        entry["text"] = json!(said);
                    }
                }
            }
            continue;
        }
        if let Some(content) = line.strip_prefix('\t') {
            match (section, last) {
                ("register", Some(index)) => {
                    // A line of the register's text.
                    let entry = &mut entries[index];
                    let before = entry["text"].as_str().map(str::to_string);
                    entry["text"] = json!(match before {
                        Some(before) => format!("{before}\n{content}"),
                        None => content.to_string(),
                    });
                }
                ("in_file", _) => {
                    let Some((target, time)) = in_file.as_mut() else {
                        continue;
                    };
                    let mut parts = content.split('\t');
                    let mark = parts.next().unwrap_or_default();
                    let first = parts.next().and_then(|p| p.parse::<i64>().ok());
                    let second = parts.next().and_then(|p| p.parse::<i64>().ok());
                    if mark == "*" {
                        *time = first.map(|t| t * 1000);
                        continue;
                    }
                    let mut entry = new("file_mark", number);
                    entry.insert("mark".into(), json!(mark));
                    entry.insert("line_number".into(), json!(first));
                    entry.insert("column".into(), json!(second));
                    entry.insert("target_path".into(), json!(target.clone()));
                    entry.insert("time".into(), json!(*time));
                    entry.insert("text".into(), json!(content));
                    entries.push(Value::Object(entry));
                }
                _ => {}
            }
            continue;
        }
        let mut entry;
        match section {
            "command" | "search" | "expression" | "input" | "debug" => {
                entry = new(section, number);
                // `:`, `@`, `=`, `>` and a search's `?` and the character
                // that ended it.
                let skip = if section == "search" { 2 } else { 1 };
                entry.insert("text".into(), json!(line.get(skip..).unwrap_or_default()));
            }
            "register" => {
                // `"a\tLINE\t0`, the first `"` showing the one last used.
                entry = new("register", number);
                let name = line.trim_start_matches('"');
                let mut parts = name.split('\t');
                entry.insert("mark".into(), json!(parts.next()));
                entry.insert("register_type".into(), json!(parts.next()));
            }
            "file_mark" | "jump" | "buffer" => {
                // `'0  2  0  ~/notes.txt`, `-'  2  0  ...`, `%\tpath\t2\t0`
                entry = new(section, number);
                let (mark, rest) = if section == "buffer" {
                    ("", line.trim_start_matches('%').trim_start())
                } else if section == "jump" {
                    ("", line.trim_start_matches("-'"))
                } else {
                    (
                        line.get(1..2).unwrap_or_default(),
                        line.get(2..).unwrap_or_default(),
                    )
                };
                let mut parts = rest.split_whitespace();
                if section == "buffer" {
                    let mut tabbed = rest.split('\t');
                    let target = tabbed.next().unwrap_or_default();
                    entry.insert("target_path".into(), json!(vim_path(home, target)));
                    entry.insert(
                        "line_number".into(),
                        json!(tabbed.next().and_then(|p| p.parse::<i64>().ok())),
                    );
                    entry.insert(
                        "column".into(),
                        json!(tabbed.next().and_then(|p| p.parse::<i64>().ok())),
                    );
                } else {
                    let line_number = parts.next().and_then(|p| p.parse::<i64>().ok());
                    let column = parts.next().and_then(|p| p.parse::<i64>().ok());
                    let target = parts.collect::<Vec<_>>().join(" ");
                    if !mark.is_empty() {
                        entry.insert("mark".into(), json!(mark));
                    }
                    entry.insert("line_number".into(), json!(line_number));
                    entry.insert("column".into(), json!(column));
                    entry.insert("target_path".into(), json!(vim_path(home, &target)));
                }
                entry.insert("text".into(), json!(line));
            }
            "in_file" => {
                if let Some(target) = line.strip_prefix("> ") {
                    in_file = Some((vim_path(home, target), None));
                    last = None;
                    continue;
                }
                entry = new("other", number);
                entry.insert("text".into(), json!(line));
            }
            _ => {
                let (record, said) = if let Some(rest) = line.strip_prefix('~') {
                    if line == "~H" || line == "~h" {
                        continue;
                    }
                    // `~MSle0/pattern`: four flags, the offset, `~` if it
                    // was the one last used, then `/` for a search or `&`
                    // for a substitution.
                    let rest = rest.get(4..).unwrap_or_default();
                    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-');
                    let rest = rest.strip_prefix('~').unwrap_or(rest);
                    match rest.split_at_checked(1) {
                        Some(("&", said)) => ("substitute_pattern", said.to_string()),
                        Some(("/", said)) => ("search_pattern", said.to_string()),
                        _ => ("other", line.to_string()),
                    }
                } else if let Some(said) = line.strip_prefix('$') {
                    ("replacement", said.to_string())
                } else {
                    ("other", line.to_string())
                };
                entry = new(record, number);
                entry.insert("text".into(), json!(said));
            }
        }
        last = Some(entries.len());
        entries.push(Value::Object(entry));
    }
}

// ------------------------------------------------------- recently used

pub struct RecentlyUsed;

impl Parser for RecentlyUsed {
    fn artifact_id(&self) -> &'static str {
        "recently_used"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        RECENT_FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &LOOKUP,
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let read = text_of(source)?.and_then(|text| {
                let document =
                    roxmltree::Document::parse(&text).map_err(|why| format!("not read: {why}"))?;
                bookmarks(source, &document, &mut entries);
                Ok(())
            });
            if let Err(why) = read {
                let mut entry = start(source, RECENT_FIELDS);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// `%20` and the like in a URI, undone.
pub(crate) fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            if let Some(value) = text
                .get(at + 1..at + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(value);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bookmarks(source: &SourceFile, document: &roxmltree::Document<'_>, entries: &mut Vec<Value>) {
    let time = |node: roxmltree::Node<'_, '_>, name: &str| {
        // A time is written in UTC, or with how far from UTC it is.
        node.attribute(name).and_then(|text| {
            crate::ai_tools::written_time(text).or_else(|| crate::wer::iso_time(text))
        })
    };
    for bookmark in document
        .root_element()
        .children()
        .filter(|n| n.has_tag_name("bookmark"))
    {
        let mut entry = start(source, RECENT_FIELDS);
        let uri = bookmark.attribute("href");
        entry.insert("uri".into(), json!(uri));
        entry.insert(
            "target_path".into(),
            json!(uri
                .and_then(|uri| uri.strip_prefix("file://"))
                .map(percent_decoded)),
        );
        let said = |tag: &str| {
            bookmark
                .children()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .map(str::to_string)
        };
        entry.insert("title".into(), json!(said("title")));
        entry.insert("description".into(), json!(said("desc")));
        entry.insert("added".into(), json!(time(bookmark, "added")));
        entry.insert("modified".into(), json!(time(bookmark, "modified")));
        entry.insert("visited".into(), json!(time(bookmark, "visited")));
        let in_it = |tag: &'static str| {
            bookmark
                .descendants()
                .filter(move |n| n.tag_name().name() == tag)
        };
        entry.insert(
            "mime_type".into(),
            json!(in_it("mime-type").next().and_then(|n| n.attribute("type"))),
        );
        let groups: Vec<&str> = in_it("group").filter_map(|n| n.text()).collect();
        entry.insert(
            "groups".into(),
            if groups.is_empty() {
                Value::Null
            } else {
                json!(groups)
            },
        );
        entry.insert("private".into(), json!(in_it("private").next().is_some()));
        let applications: Vec<_> = in_it("application").collect();
        if applications.is_empty() {
            entries.push(Value::Object(entry));
            continue;
        }
        for application in applications {
            let mut entry = entry.clone();
            entry.insert("application".into(), json!(application.attribute("name")));
            entry.insert(
                "application_exec".into(),
                json!(application.attribute("exec")),
            );
            entry.insert(
                "application_count".into(),
                json!(application
                    .attribute("count")
                    .and_then(|c| c.parse::<u64>().ok())),
            );
            entry.insert(
                "application_time".into(),
                json!(time(application, "modified").or_else(|| {
                    application
                        .attribute("timestamp")
                        .and_then(|s| s.parse::<i64>().ok())
                        .map(|s| s * 1000)
                })),
            );
            entries.push(Value::Object(entry));
        }
    }
}

// ---------------------------------------------------------------- Neovim

/// A MessagePack value: the bytes it is written in, read from `at`.
/// Binary strings are given as text; an extension as its type and bytes'
/// count.
fn msgpack(bytes: &[u8], at: &mut usize, depth: usize) -> Option<Value> {
    if depth > 64 {
        return None;
    }
    fn take<'b>(bytes: &'b [u8], at: &mut usize, count: usize) -> Option<&'b [u8]> {
        let slice = bytes.get(*at..at.checked_add(count)?)?;
        *at += count;
        Some(slice)
    }
    fn number(bytes: &[u8], at: &mut usize, count: usize) -> Option<u64> {
        Some(
            take(bytes, at, count)?
                .iter()
                .fold(0u64, |sum, byte| (sum << 8) | u64::from(*byte)),
        )
    }
    let text = |at: &mut usize, count: usize| -> Option<Value> {
        Some(json!(String::from_utf8_lossy(take(bytes, at, count)?)))
    };
    let first = *bytes.get(*at)?;
    *at += 1;
    let list = |at: &mut usize, count: usize| -> Option<Value> {
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(msgpack(bytes, at, depth + 1)?);
        }
        Some(Value::Array(items))
    };
    let map = |at: &mut usize, count: usize| -> Option<Value> {
        let mut out = Map::new();
        for _ in 0..count {
            let key = match msgpack(bytes, at, depth + 1)? {
                Value::String(key) => key,
                other => other.to_string(),
            };
            out.insert(key, msgpack(bytes, at, depth + 1)?);
        }
        Some(Value::Object(out))
    };
    let ext = |at: &mut usize, count: usize| -> Option<Value> {
        let kind = take(bytes, at, 1)?[0] as i8;
        take(bytes, at, count)?;
        Some(json!({ "ext": kind, "size": count }))
    };
    Some(match first {
        0x00..=0x7f => json!(first),
        0x80..=0x8f => map(at, usize::from(first & 0x0f))?,
        0x90..=0x9f => list(at, usize::from(first & 0x0f))?,
        0xa0..=0xbf => text(at, usize::from(first & 0x1f))?,
        0xc0 => Value::Null,
        0xc2 => json!(false),
        0xc3 => json!(true),
        0xc4 | 0xd9 => {
            let count = number(bytes, at, 1)? as usize;
            text(at, count)?
        }
        0xc5 | 0xda => {
            let count = number(bytes, at, 2)? as usize;
            text(at, count)?
        }
        0xc6 | 0xdb => {
            let count = number(bytes, at, 4)? as usize;
            text(at, count)?
        }
        0xc7 => {
            let count = number(bytes, at, 1)? as usize;
            ext(at, count)?
        }
        0xc8 => {
            let count = number(bytes, at, 2)? as usize;
            ext(at, count)?
        }
        0xc9 => {
            let count = number(bytes, at, 4)? as usize;
            ext(at, count)?
        }
        0xca => json!(f32::from_bits(number(bytes, at, 4)? as u32)),
        0xcb => json!(f64::from_bits(number(bytes, at, 8)?)),
        0xcc => json!(number(bytes, at, 1)?),
        0xcd => json!(number(bytes, at, 2)?),
        0xce => json!(number(bytes, at, 4)?),
        0xcf => json!(number(bytes, at, 8)?),
        0xd0 => json!(number(bytes, at, 1)? as u8 as i8),
        0xd1 => json!(number(bytes, at, 2)? as u16 as i16),
        0xd2 => json!(number(bytes, at, 4)? as u32 as i32),
        0xd3 => json!(number(bytes, at, 8)? as i64),
        0xd4 => ext(at, 1)?,
        0xd5 => ext(at, 2)?,
        0xd6 => ext(at, 4)?,
        0xd7 => ext(at, 8)?,
        0xd8 => ext(at, 16)?,
        0xdc => {
            let count = number(bytes, at, 2)? as usize;
            list(at, count)?
        }
        0xdd => {
            let count = number(bytes, at, 4)? as usize;
            list(at, count)?
        }
        0xde => {
            let count = number(bytes, at, 2)? as usize;
            map(at, count)?
        }
        0xdf => {
            let count = number(bytes, at, 4)? as usize;
            map(at, count)?
        }
        0xe0..=0xff => json!(first as i8),
        0xc1 => return None,
    })
}

/// The person's home, for a ShaDa file under `~/.local`.
fn nvim_home(path: &str) -> &str {
    // On Windows the file is under the profile's local application data.
    path.split_once("/.local/")
        .or_else(|| path.split_once("/AppData/Local/nvim-data/"))
        .map_or("", |(home, _)| home)
}

/// Neovim's ShaDa file: a run of items, each its kind, the time it was
/// written (seconds), its length, and a MessagePack value. What each holds
/// is as `:h shada-format` gives it, with its defaults where a key is left
/// out.
fn shada(
    bytes: &[u8],
    home: &str,
    new: &dyn Fn(&str, usize) -> Map<String, Value>,
    entries: &mut Vec<Value>,
) {
    let mut at = 0;
    let mut number = 0;
    while at < bytes.len() {
        number += 1;
        let head = (|| {
            let kind = msgpack(bytes, &mut at, 0)?.as_u64()?;
            let time = msgpack(bytes, &mut at, 0)?.as_u64()?;
            let length = usize::try_from(msgpack(bytes, &mut at, 0)?.as_u64()?).ok()?;
            let end = at.checked_add(length).filter(|end| *end <= bytes.len())?;
            Some((kind, time, end))
        })();
        let Some((kind, time, end)) = head else {
            let mut entry = new("other", number);
            entry.insert(
                "error".into(),
                json!(format!(
                    "the item at byte {at} could not be read; the rest is left"
                )),
            );
            entries.push(Value::Object(entry));
            return;
        };
        let data = msgpack(&bytes[..end], &mut at, 0).unwrap_or(Value::Null);
        at = end;
        let time = (time > 0).then(|| time as i64 * 1000);
        let text_of = |value: &Value| value.as_str().map(str::to_string);
        let place = |entry: &mut Map<String, Value>, item: &Value| {
            let target = item.get("f").and_then(Value::as_str).unwrap_or_default();
            entry.insert("target_path".into(), json!(vim_path(home, target)));
            entry.insert(
                "line_number".into(),
                json!(item.get("l").and_then(Value::as_i64).unwrap_or(1)),
            );
            entry.insert(
                "column".into(),
                json!(item.get("c").and_then(Value::as_i64).unwrap_or(0)),
            );
        };
        let mark_name = |item: &Value| {
            let code = item
                .get("n")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(b'"'));
            u32::try_from(code)
                .ok()
                .and_then(char::from_u32)
                .map(|c| c.to_string())
        };
        let mut push = |record: &str, fill: &dyn Fn(&mut Map<String, Value>)| {
            let mut entry = new(record, number);
            entry.insert("time".into(), json!(time));
            fill(&mut entry);
            entries.push(Value::Object(entry));
        };
        match kind {
            1 => push("header", &|entry| {
                entry.insert("text".into(), json!(data.to_string()));
            }),
            2 => {
                let substitute = data.get("ss").and_then(Value::as_bool).unwrap_or(false);
                let record = if substitute {
                    "substitute_pattern"
                } else {
                    "search_pattern"
                };
                push(record, &|entry| {
                    entry.insert("text".into(), json!(data.get("sp").and_then(text_of)));
                });
            }
            3 => push("replacement", &|entry| {
                entry.insert("text".into(), json!(data.get(0).and_then(text_of)));
            }),
            4 => {
                let record = match data.get(0).and_then(Value::as_u64) {
                    Some(0) => "command",
                    Some(1) => "search",
                    Some(2) => "expression",
                    Some(3) => "input",
                    Some(4) => "debug",
                    _ => "other",
                };
                push(record, &|entry| {
                    entry.insert("text".into(), json!(data.get(1).and_then(text_of)));
                });
            }
            5 => push("register", &|entry| {
                let lines: Vec<String> = data
                    .get("rc")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(text_of)
                    .collect();
                let kind = match data.get("rt").and_then(Value::as_u64).unwrap_or(0) {
                    0 => "CHAR",
                    1 => "LINE",
                    2 => "BLOCK",
                    _ => "other",
                };
                let name = data
                    .get("n")
                    .and_then(Value::as_u64)
                    .and_then(|code| u32::try_from(code).ok())
                    .and_then(char::from_u32)
                    .map(|c| c.to_string());
                entry.insert("mark".into(), json!(name));
                entry.insert("register_type".into(), json!(kind));
                entry.insert("text".into(), json!(lines.join("\n")));
            }),
            6 => push("variable", &|entry| {
                let name = data.get(0).and_then(text_of).unwrap_or_default();
                let value = data.get(1).cloned().unwrap_or(Value::Null);
                entry.insert("text".into(), json!(format!("{name} = {value}")));
            }),
            7 | 10 => push("file_mark", &|entry| {
                entry.insert("mark".into(), json!(mark_name(&data)));
                place(entry, &data);
            }),
            8 => push("jump", &|entry| place(entry, &data)),
            11 => push("change", &|entry| place(entry, &data)),
            9 => {
                for item in data.as_array().into_iter().flatten() {
                    push("buffer", &|entry| place(entry, item));
                }
            }
            _ => push("other", &|entry| {
                entry.insert("text".into(), json!(data.to_string()));
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(parser: &dyn Parser, path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        let entries = parser.parse(&[source]).unwrap();
        crate::assert_declared_fields(parser.artifact_id(), parser.fields(), &entries);
        entries
    }

    const VIMINFO: &str = "# This viminfo file was generated by Vim 9.1.\n\
|1,4\n\
*encoding=utf-8\n\
~H\n\
# Last Search Pattern:\n\
~MSle0/second\n\
\n\
# Last Substitute Search Pattern:\n\
~MSle0~&second\n\
\n\
# Last Substitute String:\n\
$2nd\n\
\n\
# Command Line History (newest to oldest):\n\
:wq\n\
|2,0,1709285400,,\"wq\"\n\
:echo \"a, b\"\n\
|2,0,1709285300,,\"echo \\\"a, b\\\"\"\n\
\n\
# Search String History (newest to oldest):\n\
?/localhost\n\
|2,1,1709285200,47,\"localhost\"\n\
\n\
# Input Line History (newest to oldest):\n\
@ada\n\
\n\
# Registers:\n\
\"\"a\tLINE\t0\n\
\tfirst line\n\
\tsecond line\n\
|3,1,10,1,2,0,1709285100,\"first line\",\"second line\"\n\
\n\
# File marks:\n\
'0  2  0  ~/notes.txt\n\
|4,48,2,0,1709285400,\"~/notes.txt\"\n\
\n\
# Jumplist (newest first):\n\
-'  1  0  /etc/hosts\n\
|4,39,1,0,1709285000,\"/etc/hosts\"\n\
\n\
# History of marks within files (newest to oldest):\n\
\n\
> ~/notes.txt\n\
\t*\t1709285400\t0\n\
\t\"\t2\t0\n\
\tb\t1\t0\n";

    #[test]
    fn vims_file_gives_what_was_typed_and_opened_with_its_times() {
        let entries = read(&ProgramHistories, "/home/ada/.viminfo", VIMINFO);
        let seen: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| {
                (
                    e["record"].as_str().unwrap(),
                    e["text"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            &seen[..7],
            &[
                ("search_pattern", "second"),
                ("substitute_pattern", "second"),
                ("replacement", "2nd"),
                ("command", "wq"),
                ("command", "echo \"a, b\""),
                ("search", "localhost"),
                ("input", "ada"),
            ]
        );
        assert_eq!(entries[3]["time"], 1_709_285_400_000_i64);
        assert_eq!(entries[3]["program"], "vim");
        assert_eq!(entries[3]["line"], 15);
        assert_eq!(entries[6]["time"], Value::Null, "no time was kept");
        let register = &entries[7];
        assert_eq!(register["record"], "register");
        assert_eq!(register["mark"], "a");
        assert_eq!(register["register_type"], "LINE");
        assert_eq!(register["text"], "first line\nsecond line");
        assert_eq!(register["time"], 1_709_285_100_000_i64);
        let mark = &entries[8];
        assert_eq!(
            (&mark["record"], &mark["mark"], &mark["line_number"]),
            (&json!("file_mark"), &json!("0"), &json!(2))
        );
        assert_eq!(mark["target_path"], "/home/ada/notes.txt");
        assert_eq!(mark["text"], "'0  2  0  ~/notes.txt");
        assert_eq!(entries[9]["record"], "jump");
        assert_eq!(entries[9]["target_path"], "/etc/hosts");
        assert_eq!(entries[9]["time"], 1_709_285_000_000_i64);
        let in_file: Vec<&Value> = entries[10..].iter().collect();
        assert_eq!(in_file.len(), 2);
        assert_eq!(in_file[1]["mark"], "b");
        assert_eq!(in_file[1]["target_path"], "/home/ada/notes.txt");
        assert_eq!(in_file[1]["time"], 1_709_285_400_000_i64);
    }

    #[test]
    fn a_vim_file_from_before_vim_8_has_no_times() {
        let entries = read(
            &ProgramHistories,
            "/root/.viminfo",
            "# Command Line History (newest to oldest):\n:q\n\n# File marks:\n'0  1  0  ~/a b.txt\n",
        );
        assert_eq!(entries[0]["text"], "q");
        assert_eq!(entries[0]["time"], Value::Null);
        assert_eq!(entries[1]["target_path"], "/root/a b.txt");
    }

    #[test]
    fn each_line_of_a_programs_history_is_a_command() {
        let entries = read(
            &ProgramHistories,
            "/home/ada/.mysql_history",
            "_HiStOrY_V2_\nshow\\040databases;\nselect\\040'a\\040b\\134\\\\';\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["program"], "mysql");
        assert_eq!(entries[0]["text"], "show databases;");
        assert_eq!(entries[0]["line"], 2);
        assert_eq!(entries[1]["text"], "select 'a b\\\\';");
        let entries = read(
            &ProgramHistories,
            "/home/ada/.psql_history",
            "select 1\u{1}from t;\n\\q\n",
        );
        assert_eq!(entries[0]["text"], "select 1\nfrom t;");
        let entries = read(
            &ProgramHistories,
            "/home/ada/.local/share/nano/search_history",
            "figures\nlab\n\nLAB\n\nsort\n",
        );
        let said: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e["record"].as_str().unwrap(), e["text"].as_str().unwrap()))
            .collect();
        assert_eq!(
            said,
            [
                ("search", "figures"),
                ("search", "lab"),
                ("replacement", "LAB"),
                ("command", "sort")
            ]
        );
        assert_eq!(entries[0]["program"], "nano");
        let entries = read(
            &ProgramHistories,
            "/home/ada/.local/share/nano/filepos_history",
            "/home/ada/my notes.md 12 3\n",
        );
        assert_eq!(entries[0]["record"], "file_mark");
        assert_eq!(entries[0]["target_path"], "/home/ada/my notes.md");
        assert_eq!(entries[0]["line_number"], 12);
        assert_eq!(entries[0]["column"], 3);
        for (path, program) in [
            ("/home/ada/.php_history", "php"),
            ("/home/ada/.local/state/irb/history", "irb"),
            ("/home/ada/.mongodb/mongosh/mongosh_repl_history", "mongosh"),
            ("/home/ada/.dbshell", "mongo"),
        ] {
            let entries = read(&ProgramHistories, path, "one\ntwo");
            assert_eq!(entries[1]["program"], program, "{path}");
            assert_eq!(entries[1]["text"], "two");
        }
        let entries = read(&ProgramHistories, "/home/ada/.node_repl_history", "b\na");
        assert_eq!(entries[1]["text"], "a");
        assert_eq!(entries[0]["program"], "node");
    }

    #[test]
    fn wget_gives_its_own() {
        let entries = read(
            &ProgramHistories,
            "/home/ada/.wget-hsts",
            "# HSTS 1.0 Known Hosts database for GNU Wget.\nexample.invalid\t0\t1\t1709285400\t31536000\n",
        );
        let site = &entries[0];
        assert_eq!(site["record"], "site");
        assert_eq!(site["host"], "example.invalid");
        assert_eq!(site["include_subdomains"], true);
        assert_eq!(site["time"], 1_709_285_400_000_i64);
        assert_eq!(site["expires"], (1_709_285_400_i64 + 31_536_000) * 1000);
    }

    #[test]
    fn each_file_each_program_used_is_an_entry() {
        let xbel = r#"<?xml version="1.0" encoding="UTF-8"?>
<xbel version="1.0" xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks" xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info">
  <bookmark href="file:///home/ada/lab%20file.txt" added="2024-03-01T09:30:00.123456Z" modified="2024-03-01T09:31:00Z" visited="2024-03-01T04:30:00.500000-05">
    <title>lab</title>
    <info><metadata owner="http://freedesktop.org">
      <mime:mime-type type="text/plain"/>
      <bookmark:groups><bookmark:group>lab-group</bookmark:group></bookmark:groups>
      <bookmark:applications>
        <bookmark:application name="gedit" exec="&apos;gedit %u&apos;" modified="2024-03-01T09:31:00Z" count="2"/>
        <bookmark:application name="eog" exec="&apos;eog %u&apos;" timestamp="1709285400" count="1"/>
      </bookmark:applications>
      <bookmark:private/>
    </metadata></info>
  </bookmark>
  <bookmark href="https://example.invalid/" added="2024-03-01T09:30:00Z"/>
</xbel>"#;
        let entries = read(
            &RecentlyUsed,
            "/home/ada/.local/share/recently-used.xbel",
            xbel,
        );
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(first["target_path"], "/home/ada/lab file.txt");
        assert_eq!(first["title"], "lab");
        assert_eq!(first["mime_type"], "text/plain");
        assert_eq!(first["added"], 1_709_285_400_123_i64);
        // A time written with how far it is from UTC.
        assert_eq!(first["visited"], 1_709_285_400_500_i64);
        assert_eq!(first["application"], "gedit");
        assert_eq!(first["application_exec"], "'gedit %u'");
        assert_eq!(first["application_count"], 2);
        assert_eq!(first["application_time"], 1_709_285_460_000_i64);
        assert_eq!(first["groups"], json!(["lab-group"]));
        assert_eq!(first["private"], true);
        assert_eq!(entries[1]["application_time"], 1_709_285_400_000_i64);
        assert_eq!(entries[2]["target_path"], Value::Null);
        assert_eq!(entries[2]["application"], Value::Null);
        let broken = read(
            &RecentlyUsed,
            "/home/ada/.local/share/recently-used.xbel",
            "<xbel>",
        );
        assert!(broken[0]["error"].as_str().unwrap().contains("not read"));
    }
    /// MessagePack, as Neovim writes it, for the made-up ShaDa below.
    enum Mp<'a> {
        U(u64),
        S(&'a str),
        B(bool),
        A(Vec<Mp<'a>>),
        M(Vec<(&'a str, Mp<'a>)>),
    }

    fn pack(value: &Mp, out: &mut Vec<u8>) {
        match value {
            Mp::U(n) if *n < 128 => out.push(*n as u8),
            Mp::U(n) => {
                out.push(0xcf);
                out.extend_from_slice(&n.to_be_bytes());
            }
            Mp::S(text) => {
                out.push(0xd9);
                out.push(text.len() as u8);
                out.extend_from_slice(text.as_bytes());
            }
            Mp::B(flag) => out.push(if *flag { 0xc3 } else { 0xc2 }),
            Mp::A(items) => {
                out.push(0x90 | items.len() as u8);
                for item in items {
                    pack(item, out);
                }
            }
            Mp::M(pairs) => {
                out.push(0x80 | pairs.len() as u8);
                for (key, item) in pairs {
                    // Neovim 0.10 writes keys as binary strings.
                    out.push(0xc4);
                    out.push(key.len() as u8);
                    out.extend_from_slice(key.as_bytes());
                    pack(item, out);
                }
            }
        }
    }

    fn item(kind: u64, time: u64, data: Mp, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        pack(&data, &mut body);
        pack(&Mp::U(kind), out);
        pack(&Mp::U(time), out);
        pack(&Mp::U(body.len() as u64), out);
        out.extend_from_slice(&body);
    }

    #[test]
    fn neovim_shada_is_read_item_by_item() {
        use Mp::*;
        let mut bytes = Vec::new();
        item(
            1,
            1_709_285_000,
            M(vec![
                ("generator", S("nvim")),
                ("version", S("NVIM v0.10.4")),
            ]),
            &mut bytes,
        );
        item(
            2,
            1_709_285_100,
            M(vec![("sp", S("needle")), ("sb", B(true))]),
            &mut bytes,
        );
        item(
            2,
            1_709_285_110,
            M(vec![("sp", S("old")), ("ss", B(true))]),
            &mut bytes,
        );
        item(3, 1_709_285_120, A(vec![S("new")]), &mut bytes);
        item(
            4,
            1_709_285_200,
            A(vec![U(0), S("w /tmp/out.txt")]),
            &mut bytes,
        );
        item(
            4,
            1_709_285_210,
            A(vec![U(1), S("needle"), U(47)]),
            &mut bytes,
        );
        item(
            5,
            1_709_285_300,
            M(vec![
                ("n", U(u64::from(b'a'))),
                ("rc", A(vec![S("one"), S("two")])),
                ("rt", U(1)),
            ]),
            &mut bytes,
        );
        item(
            7,
            1_709_285_400,
            M(vec![
                ("n", U(u64::from(b'0'))),
                ("f", S("/home/ada/notes.txt")),
                ("l", U(3)),
            ]),
            &mut bytes,
        );
        item(
            8,
            1_709_285_500,
            M(vec![("f", S("~/notes.txt")), ("l", U(7)), ("c", U(2))]),
            &mut bytes,
        );
        item(
            9,
            1_709_285_600,
            A(vec![
                M(vec![("f", S("/home/ada/a.txt"))]),
                M(vec![("f", S("/home/ada/b.txt")), ("l", U(4))]),
            ]),
            &mut bytes,
        );
        item(
            10,
            1_709_285_700,
            M(vec![
                ("f", S("/home/ada/notes.txt")),
                ("n", U(u64::from(b'x'))),
            ]),
            &mut bytes,
        );
        item(
            11,
            1_709_285_800,
            M(vec![("f", S("/home/ada/notes.txt")), ("l", U(9))]),
            &mut bytes,
        );
        item(6, 1_709_285_900, A(vec![S("LAB"), U(42)]), &mut bytes);
        let source = SourceFile::from_bytes("/home/ada/.local/state/nvim/shada/main.shada", bytes);
        let entries = ProgramHistories.parse(&[source]).unwrap();
        crate::assert_declared_fields("program_histories", HISTORY_FIELDS, &entries);
        let got: Vec<(&str, Value)> = entries
            .iter()
            .map(|e| (e["record"].as_str().unwrap(), e["text"].clone()))
            .collect();
        assert_eq!(entries[0]["program"], "neovim");
        assert_eq!(got[1], ("search_pattern", json!("needle")));
        assert_eq!(got[2], ("substitute_pattern", json!("old")));
        assert_eq!(got[3], ("replacement", json!("new")));
        assert_eq!(got[4], ("command", json!("w /tmp/out.txt")));
        assert_eq!(got[5], ("search", json!("needle")));
        assert_eq!(entries[4]["time"], 1_709_285_200_000i64);
        assert_eq!(entries[4]["line"], 5);
        let register = &entries[6];
        assert_eq!(register["mark"], "a");
        assert_eq!(register["register_type"], "LINE");
        assert_eq!(register["text"], "one\ntwo");
        let mark = &entries[7];
        assert_eq!(
            (mark["record"].as_str(), mark["mark"].as_str()),
            (Some("file_mark"), Some("0"))
        );
        assert_eq!(
            (mark["line_number"].as_i64(), mark["column"].as_i64()),
            (Some(3), Some(0))
        );
        assert_eq!(entries[8]["target_path"], "/home/ada/notes.txt");
        assert_eq!(entries[8]["column"], 2);
        assert_eq!(entries[9]["record"], "buffer");
        assert_eq!(entries[10]["record"], "buffer");
        assert_eq!(entries[10]["line_number"], 4);
        assert_eq!(entries[10]["line"], 10);
        assert_eq!(entries[11]["mark"], "x");
        assert_eq!(entries[12]["record"], "change");
        assert_eq!(entries[12]["line_number"], 9);
        assert_eq!(got[13], ("variable", json!("LAB = 42")));

        // A file cut short keeps what came before, and says where it stopped.
        let mut cut = Vec::new();
        item(4, 1_709_285_200, A(vec![U(0), S("q")]), &mut cut);
        cut.extend_from_slice(&[4, 0xce, 0, 0]);
        let source = SourceFile::from_bytes("/home/ada/.local/state/nvim/shada/main.shada", cut);
        let entries = ProgramHistories.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["text"], "q");
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("could not be read"));
    }

    #[test]
    fn a_windows_profiles_histories_are_read_and_their_paths_are_windows_paths() {
        let entries = read(
            &ProgramHistories,
            r"C:\Users\ada\_viminfo",
            "# Command Line History (newest to oldest):\r\n:q\r\n\r\n# File marks:\r\n'0  1  0  ~\\notes\\a b.txt\r\n'1  3  0  D:/lab/c.txt\r\n",
        );
        assert_eq!(entries[0]["program"], "vim");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["path"], r"C:\Users\ada\_viminfo");
        assert_eq!(entries[1]["target_path"], r"C:\Users\ada\notes\a b.txt");
        assert_eq!(entries[1]["text"], r"'0  1  0  ~\notes\a b.txt");
        assert_eq!(entries[2]["target_path"], r"D:\lab\c.txt");
        // The Vim that comes with Git for Windows names a drive as a folder.
        let bash = read(
            &ProgramHistories,
            r"C:\Users\ada\.viminfo",
            "# File marks:\n'0  1  0  /d/lab/c.txt\n'1  1  0  /usr/share/x\n",
        );
        assert_eq!(bash[0]["target_path"], r"D:\lab\c.txt");
        assert_eq!(bash[1]["target_path"], "/usr/share/x");
        // On Linux a folder of one letter is a folder.
        let linux = read(
            &ProgramHistories,
            "/home/ada/.viminfo",
            "# File marks:\n'0  1  0  /d/lab/c.txt\n",
        );
        assert_eq!(linux[0]["target_path"], "/d/lab/c.txt");

        let psql = read(
            &ProgramHistories,
            r"C:\Users\ada\AppData\Roaming\postgresql\psql_history",
            "select 1;\r\n",
        );
        assert_eq!(psql[0]["program"], "psql");
        assert_eq!(psql[0]["text"], "select 1;");
        assert_eq!(
            nvim_home("C:/Users/ada/AppData/Local/nvim-data/shada/main.shada"),
            "C:/Users/ada"
        );
    }
}
