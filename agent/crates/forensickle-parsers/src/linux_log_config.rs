//! `log_config`: what the logging daemons keep, throw away and send
//! elsewhere. rsyslog's and syslog-ng's settings, and the journal's
//! (journald, and the programs that upload journals to another machine
//! or take them in). An intruder who wants no record of what they do
//! changes these: a rule that throws away the messages of sshd or sudo,
//! a journal kept only in memory, logs sent to a machine of theirs; and
//! a rule that runs a program with each message runs it as root, each
//! time a message comes.
//!
//! One entry for each rule, setting or statement:
//!   program       `rsyslog`, `syslogd` (`/etc/syslog.conf`), `syslog-ng`,
//!                 `journald`, `journal-upload` or `journal-remote`
//!   form          rsyslog: `rule`, `module`, `input`, `include`,
//!                 `template`, `ruleset` or `setting`; syslog-ng: the
//!                 statement's kind (`source`, `destination`, `filter`,
//!                 `log`, `options`, `include`, `version` and the rest);
//!                 the journal's programs: `setting`
//!   name          a module's, input's, template's, ruleset's or
//!                 syslog-ng object's name; a setting's name
//!   selector      which messages a rule is for: rsyslog's selector
//!                 (`auth,authpriv.*`), property filter or `if`
//!                 condition, with the conditions of the blocks it is in
//!   action        what a rule does with them, as written
//!   value         a setting's value; a statement's text, whitespace run
//!                 together
//!   destination   where messages go: files, pipes, programs, users, or
//!                 machines, as written
//!   remote        the machines messages are sent to (`host:port`)
//!   ruleset       the rsyslog ruleset a rule is in
//!   concern       a rule that throws messages away, one that runs a
//!                 program with each message (with what `command_concern`
//!                 says of it), or a journal not kept on disk
//!   line          the line it starts on

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, failed, text_of};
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
    "program",
    "form",
    "setting",
    "selector",
    "action",
    "value",
    "destination",
    "remote",
    "ruleset",
    "concern",
    "line",
    "error",
];

const DISCARD: &str = "the messages it matches are thrown away";
const RUNS: &str = "a program is run with each message";

pub struct LogConfig;

/// What a rule found, to be made into a row.
#[derive(Default)]
struct Found {
    form: &'static str,
    name: Option<String>,
    selector: Option<String>,
    action: Option<String>,
    value: Option<String>,
    destination: Vec<String>,
    remote: Vec<String>,
    ruleset: Option<String>,
    concern: Vec<String>,
    line: usize,
}

impl Found {
    fn into_map(self) -> Map<String, Value> {
        let mut own = Map::new();
        own.insert("form".into(), json!(self.form));
        own.insert("setting".into(), json!(self.name));
        own.insert("selector".into(), json!(self.selector));
        own.insert("action".into(), json!(self.action));
        own.insert("value".into(), json!(self.value));
        let list = |v: Vec<String>| if v.is_empty() { Value::Null } else { json!(v) };
        own.insert("destination".into(), list(self.destination));
        own.insert("remote".into(), list(self.remote));
        own.insert("ruleset".into(), json!(self.ruleset));
        let concern = if self.concern.is_empty() {
            Value::Null
        } else {
            json!(self.concern.join("; "))
        };
        own.insert("concern".into(), concern);
        own.insert("line".into(), json!(self.line));
        own
    }
}

/// The `key="value"` pairs inside the outer brackets of an rsyslog
/// object, keys lower-cased.
fn params(text: &str) -> Vec<(String, String)> {
    let Some(open) = text.find('(') else {
        return Vec::new();
    };
    let inner = &text[open + 1..];
    let mut out = Vec::new();
    let mut chars = inner.char_indices().peekable();
    let mut key = String::new();
    while let Some((_, c)) = chars.next() {
        match c {
            '=' => {
                while chars.peek().is_some_and(|(_, c)| c.is_whitespace()) {
                    chars.next();
                }
                let mut value = String::new();
                match chars.peek().map(|(_, c)| *c) {
                    Some(q @ ('"' | '\'')) => {
                        chars.next();
                        while let Some((_, c)) = chars.next() {
                            if c == '\\' {
                                if let Some((_, n)) = chars.next() {
                                    value.push(n);
                                }
                            } else if c == q {
                                break;
                            } else {
                                value.push(c);
                            }
                        }
                    }
                    Some('[') => {
                        for (_, c) in chars.by_ref() {
                            value.push(c);
                            if c == ']' {
                                break;
                            }
                        }
                    }
                    _ => {
                        while let Some((_, c)) = chars.peek() {
                            if c.is_whitespace() || *c == ')' {
                                break;
                            }
                            value.push(*c);
                            chars.next();
                        }
                    }
                }
                out.push((key.trim().to_ascii_lowercase(), value));
                key.clear();
            }
            ')' => break,
            c if c.is_whitespace() => {
                if !key.trim().is_empty() && chars.peek().is_some_and(|(_, c)| *c != '=') {
                    // A word with no value: keep looking for the next key.
                    let next_is_eq = {
                        let mut look = chars.clone();
                        loop {
                            match look.next() {
                                Some((_, c)) if c.is_whitespace() => continue,
                                Some((_, '=')) => break true,
                                _ => break false,
                            }
                        }
                    };
                    if !next_is_eq {
                        key.clear();
                    }
                }
            }
            c => key.push(c),
        }
    }
    out
}

fn param<'a>(list: &'a [(String, String)], key: &str) -> Option<&'a str> {
    list.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Where an rsyslog action sends messages, and what is worth a look.
fn action_info(action: &str, found: &mut Found) {
    let a = action.trim();
    if a == "~" || a.eq_ignore_ascii_case("stop") {
        found.concern.push(DISCARD.into());
        return;
    }
    if a.to_ascii_lowercase().starts_with("action(") {
        let list = params(a);
        let kind = param(&list, "type").unwrap_or("").to_ascii_lowercase();
        match kind.as_str() {
            "omfwd" | "omrelp" => {
                let target = param(&list, "target").unwrap_or("");
                let port = param(&list, "port");
                let protocol = param(&list, "protocol");
                let place = match port {
                    Some(port) => format!("{target}:{port}"),
                    None => target.to_string(),
                };
                found.remote.push(place.clone());
                found.destination.push(match protocol {
                    Some(p) => format!("{kind} {place} ({p})"),
                    None => format!("{kind} {place}"),
                });
            }
            "omfile" => {
                let file = param(&list, "file").or_else(|| param(&list, "dynafile"));
                if let Some(file) = file {
                    if file == "/dev/null" {
                        found.concern.push(DISCARD.into());
                    }
                    found.destination.push(file.to_string());
                }
            }
            "omprog" => {
                let binary = param(&list, "binary").unwrap_or("");
                found.destination.push(binary.to_string());
                found.concern.push(RUNS.into());
                if let Some(more) = crate::linux_concern::command_concern(binary) {
                    found.concern.push(more);
                }
            }
            "omusrmsg" => {
                found
                    .destination
                    .push(format!("users {}", param(&list, "users").unwrap_or("")));
            }
            "" => {}
            other => found.destination.push(other.to_string()),
        }
        return;
    }
    let a = a.strip_prefix('-').unwrap_or(a);
    let before_template = a.split(';').next().unwrap_or(a).trim();
    if let Some(rest) = before_template.strip_prefix('@') {
        let rest = rest.strip_prefix('@').unwrap_or(rest);
        let rest = rest.strip_prefix("(o)").unwrap_or(rest);
        let host = rest
            .strip_prefix('(')
            .and_then(|r| r.split_once(')'))
            .map(|(_, h)| h)
            .unwrap_or(rest);
        found.remote.push(host.to_string());
        found.destination.push(before_template.to_string());
    } else if let Some(rest) = before_template.strip_prefix(":omfwd:") {
        found.remote.push(rest.to_string());
        found.destination.push(before_template.to_string());
    } else if let Some(program) = before_template.strip_prefix('^') {
        found.destination.push(program.to_string());
        found.concern.push(RUNS.into());
        if let Some(more) = crate::linux_concern::command_concern(program) {
            found.concern.push(more);
        }
    } else if before_template.starts_with('/') || before_template.starts_with('|') {
        if before_template == "/dev/null" {
            found.concern.push(DISCARD.into());
        }
        found.destination.push(before_template.to_string());
    } else if let Some(users) = before_template.strip_prefix(":omusrmsg:") {
        found.destination.push(format!("users {users}"));
    } else if before_template == "*" {
        found.destination.push("users *".into());
    } else if !before_template.is_empty()
        && before_template
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ',' || c == '_' || c == '-')
    {
        // A list of users to write to.
        found.destination.push(format!("users {before_template}"));
    }
}

/// rsyslog's statements, each with the line it starts on. A statement
/// goes on while a bracket or quote is open; braces stand alone.
fn statements(text: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start = 1;
    let mut line = 1;
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    let push = |current: &mut String, start: usize, out: &mut Vec<(String, usize)>| {
        let said = current.trim();
        if !said.is_empty() {
            out.push((said.to_string(), start));
        }
        current.clear();
    };
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            current.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    current.push(n);
                    if n == '\n' {
                        line += 1;
                    }
                }
            } else if c == q {
                quote = None;
            } else if c == '\n' {
                line += 1;
                if depth == 0 {
                    // A quote left open on a line of its own ends there.
                    quote = None;
                    current.pop();
                    push(&mut current, start, &mut out);
                }
            }
            continue;
        }
        match c {
            '#' => {
                // A comment, to the end of the line.
                for n in chars.by_ref() {
                    if n == '\n' {
                        line += 1;
                        if depth == 0 {
                            push(&mut current, start, &mut out);
                        } else {
                            current.push(' ');
                        }
                        break;
                    }
                }
            }
            '"' | '\'' => {
                if current.trim().is_empty() {
                    start = line;
                }
                quote = Some(c);
                current.push(c);
            }
            '(' => {
                depth += 1;
                current.push(c);
            }
            ')' => {
                depth -= 1;
                current.push(c);
            }
            '{' | '}' if depth == 0 => {
                push(&mut current, start, &mut out);
                out.push((c.to_string(), line));
            }
            '\n' => {
                line += 1;
                if depth > 0 {
                    current.push(' ');
                } else {
                    push(&mut current, start, &mut out);
                }
            }
            c => {
                if current.trim().is_empty() {
                    start = line;
                }
                current.push(c);
            }
        }
    }
    push(&mut current, start, &mut out);
    out
}

struct Block {
    ruleset: Option<String>,
    condition: Option<String>,
}

fn rsyslog(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    let mut blocks: Vec<Block> = Vec::new();
    // What a `{` that comes next opens.
    let mut opening: Option<Block> = None;
    // An `if ... then` whose action is the next statement.
    let mut pending: Option<String> = None;
    let mut last_condition: Option<String> = None;
    let mut last_selector: Option<String> = None;
    let mut legacy_ruleset: Option<String> = None;
    let ruleset_now = |blocks: &[Block], legacy: &Option<String>| {
        blocks
            .iter()
            .rev()
            .find_map(|b| b.ruleset.clone())
            .or_else(|| legacy.clone())
    };
    let conditions = |blocks: &[Block]| {
        let list: Vec<String> = blocks.iter().filter_map(|b| b.condition.clone()).collect();
        list
    };
    for (said, line) in statements(text) {
        if said == "{" {
            blocks.push(opening.take().unwrap_or(Block {
                ruleset: None,
                condition: pending.take(),
            }));
            continue;
        }
        if said == "}" {
            blocks.pop();
            continue;
        }
        opening = None;
        let lower = said.to_ascii_lowercase();
        let mut found = Found {
            line,
            ruleset: ruleset_now(&blocks, &legacy_ruleset),
            ..Found::default()
        };
        let with_conditions = |own: Option<String>, blocks: &[Block]| {
            let mut list = conditions(blocks);
            list.extend(own);
            if list.is_empty() {
                None
            } else {
                Some(list.join("; "))
            }
        };
        if let Some(condition) = pending.take() {
            // The action of an `if ... then` on the line before.
            found.form = "rule";
            found.selector = with_conditions(Some(condition), &blocks);
            found.action = Some(said.clone());
            action_info(&said, &mut found);
            row(found.into_map());
            continue;
        }
        if said.starts_with('$') {
            let (name, rest) = said.split_once(char::is_whitespace).unwrap_or((&said, ""));
            let rest = rest.trim();
            found.name = Some(name.to_string());
            found.value = Some(rest.to_string());
            found.form = match name.to_ascii_lowercase().as_str() {
                "$modload" => "module",
                "$includeconfig" => "include",
                "$ruleset" => {
                    legacy_ruleset = Some(rest.to_string());
                    "ruleset"
                }
                "$template" => "template",
                _ => "setting",
            };
            if found.form == "include" {
                found.name = Some(rest.to_string());
            }
            if found.form == "module" || found.form == "template" {
                found.name = Some(rest.split(',').next().unwrap_or(rest).trim().to_string());
            }
            row(found.into_map());
            continue;
        }
        let object = lower.split('(').next().unwrap_or("").trim().to_string();
        if lower.contains('(')
            && !object.is_empty()
            && object
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && object != "action"
            && object != "if"
        {
            let list = params(&said);
            found.value = Some(said.clone());
            match object.as_str() {
                "module" => {
                    found.form = "module";
                    found.name = param(&list, "load").map(str::to_string);
                }
                "input" => {
                    found.form = "input";
                    found.name = param(&list, "type").map(str::to_string);
                }
                "template" => {
                    found.form = "template";
                    found.name = param(&list, "name").map(str::to_string);
                }
                "ruleset" => {
                    found.form = "ruleset";
                    found.name = param(&list, "name").map(str::to_string);
                    opening = Some(Block {
                        ruleset: found.name.clone(),
                        condition: None,
                    });
                }
                "include" => {
                    found.form = "include";
                    found.name = param(&list, "file")
                        .or_else(|| param(&list, "text"))
                        .map(str::to_string);
                }
                _ => {
                    found.form = "setting";
                    found.name = Some(object.clone());
                }
            }
            row(found.into_map());
            continue;
        }
        found.form = "rule";
        if lower.starts_with("if ") || lower.starts_with("if(") || lower.starts_with("else") {
            let (condition, action) = if lower.starts_with("else") {
                let rest = said[4..].trim();
                let cond = format!("not ({})", last_condition.clone().unwrap_or_default());
                (cond, rest.to_string())
            } else {
                match lower.find(" then") {
                    Some(at) => (
                        said[2..at].trim().to_string(),
                        said[at + 5..].trim().to_string(),
                    ),
                    None => (said[2..].trim().to_string(), String::new()),
                }
            };
            last_condition = Some(condition.clone());
            if action.is_empty() {
                pending = Some(condition);
                continue;
            }
            found.selector = with_conditions(Some(condition), &blocks);
            found.action = Some(action.clone());
            action_info(&action, &mut found);
            row(found.into_map());
            continue;
        }
        let (selector, action) = if let Some(rest) = said.strip_prefix('&') {
            (last_selector.clone(), rest.trim().to_string())
        } else if lower.starts_with("action(") || lower == "stop" || said == "~" {
            (None, said.clone())
        } else if said.starts_with(':') {
            // `:property, compare, "value" action`
            let mut commas = 0;
            let mut cut = said.len();
            let mut in_quote = false;
            let mut escaped = false;
            for (at, c) in said.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match c {
                    '\\' if in_quote => escaped = true,
                    '"' if commas >= 2 => {
                        if in_quote {
                            cut = at + 1;
                            break;
                        }
                        in_quote = true;
                    }
                    ',' if !in_quote => commas += 1,
                    _ => {}
                }
            }
            (
                Some(said[..cut].trim().to_string()),
                said[cut..].trim().to_string(),
            )
        } else {
            let (s, a) = said.split_once(char::is_whitespace).unwrap_or((&said, ""));
            (Some(s.to_string()), a.trim().to_string())
        };
        if !said.starts_with('&') && selector.is_some() {
            last_selector = selector.clone();
        }
        found.selector = with_conditions(selector, &blocks);
        found.action = Some(action.clone());
        action_info(&action, &mut found);
        row(found.into_map());
    }
}

/// Text with syslog-ng's comments taken out, quotes kept.
fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                out.push(c);
            }
            '#' => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The drivers a syslog-ng body names, at its top level: each name with
/// its first argument and its text.
fn drivers(body: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let bytes: Vec<char> = body.chars().collect();
    let mut at = 0;
    while at < bytes.len() {
        let c = bytes[at];
        if c.is_ascii_alphabetic() {
            let start = at;
            while at < bytes.len()
                && (bytes[at].is_ascii_alphanumeric() || bytes[at] == '_' || bytes[at] == '-')
            {
                at += 1;
            }
            let name: String = bytes[start..at].iter().collect();
            let mut look = at;
            while look < bytes.len() && bytes[look].is_whitespace() {
                look += 1;
            }
            if look < bytes.len() && bytes[look] == '(' {
                let mut depth = 0;
                let mut quote: Option<char> = None;
                let open = look;
                let mut end = look;
                for (offset, &d) in bytes[open..].iter().enumerate() {
                    if let Some(q) = quote {
                        if d == q {
                            quote = None;
                        }
                        continue;
                    }
                    match d {
                        '"' | '\'' => quote = Some(d),
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = open + offset;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let inner: String = bytes[open + 1..end.max(open + 1)].iter().collect();
                let first = inner
                    .trim()
                    .trim_start_matches(['"', '\''])
                    .split(['"', '\''])
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let first = if inner.trim().starts_with(['"', '\'']) {
                    inner
                        .trim()
                        .trim_start_matches(['"', '\''])
                        .split(['"', '\''])
                        .next()
                        .unwrap_or("")
                        .to_string()
                } else {
                    first
                };
                out.push((name, first, inner));
                at = end + 1;
                continue;
            }
        } else {
            at += 1;
        }
    }
    out
}

fn syslog_ng(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    let clean = without_comments(text);
    let mut line = 1;
    let mut start = 1;
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut statements: Vec<(String, usize)> = Vec::new();
    let mut chars = clean.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' {
            line += 1;
        }
        if let Some(q) = quote {
            current.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    current.push(n);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if current.trim().is_empty() && !c.is_whitespace() {
            start = line;
            if c == '@' {
                // `@version: 4.3`, `@include "scl.conf"`: to the end of the line.
                let mut said = String::from("@");
                for n in chars.by_ref() {
                    if n == '\n' {
                        line += 1;
                        break;
                    }
                    said.push(n);
                }
                statements.push((said.trim().to_string(), start));
                current.clear();
                continue;
            }
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                current.push(c);
            }
            '{' => {
                depth += 1;
                current.push(c);
            }
            '}' => {
                depth -= 1;
                current.push(c);
            }
            ';' if depth == 0 => {
                if !current.trim().is_empty() {
                    statements.push((current.trim().to_string(), start));
                }
                current.clear();
            }
            c => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        statements.push((current.trim().to_string(), start));
    }
    for (said, line) in statements {
        let mut found = Found {
            line,
            ..Found::default()
        };
        let collapsed = said.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(rest) = said.strip_prefix('@') {
            let (kind, value) = rest
                .split_once(|c: char| c.is_whitespace() || c == ':')
                .unwrap_or((rest, ""));
            found.form = match kind {
                "version" => "version",
                "include" => "include",
                "define" => "define",
                "module" => "module",
                "requires" => "requires",
                _ => "setting",
            };
            found.name = Some(kind.to_string());
            found.value = Some(value.trim().trim_matches(['"', '\'']).to_string());
            row(found.into_map());
            continue;
        }
        let head = said.split('{').next().unwrap_or("");
        let mut words = head.split_whitespace();
        let kind = words.next().unwrap_or("").to_string();
        let name = words
            .next()
            .map(|n| n.trim_matches(['"', '\'']).to_string());
        let body = match (said.find('{'), said.rfind('}')) {
            (Some(open), Some(close)) if close > open => &said[open + 1..close],
            _ => "",
        };
        found.form = match kind.as_str() {
            "source" => "source",
            "destination" => "destination",
            "filter" => "filter",
            "log" => "log",
            "options" => "options",
            "parser" => "parser",
            "rewrite" => "rewrite",
            "template" => "template",
            "block" => "block",
            "channel" => "channel",
            _ => "statement",
        };
        found.name = name.or_else(|| (found.form == "statement").then(|| kind.clone()));
        found.value = Some(collapsed);
        let list = drivers(body);
        match found.form {
            "destination" => {
                for (driver, first, inner) in &list {
                    match driver.as_str() {
                        "file" | "pipe" => {
                            if first == "/dev/null" {
                                found.concern.push(DISCARD.into());
                            }
                            found.destination.push(first.clone());
                        }
                        "program" => {
                            found.destination.push(first.clone());
                            found.concern.push(RUNS.into());
                            if let Some(more) = crate::linux_concern::command_concern(first) {
                                found.concern.push(more);
                            }
                        }
                        "network" | "tcp" | "udp" | "tcp6" | "udp6" | "syslog" => {
                            let port = drivers(inner)
                                .into_iter()
                                .find(|(d, _, _)| d == "port")
                                .map(|(_, p, _)| p);
                            let place = match port {
                                Some(port) => format!("{first}:{port}"),
                                None => first.clone(),
                            };
                            found.remote.push(place.clone());
                            found.destination.push(format!("{driver} {place}"));
                        }
                        "flags" | "persist-name" | "template" | "perm" | "owner" | "group"
                        | "dir-perm" | "create-dirs" | "dir-owner" | "dir-group" => {}
                        other => found
                            .destination
                            .push(format!("{other} {first}").trim().to_string()),
                    }
                }
            }
            "log" => {
                let mut picked = Vec::new();
                for (driver, first, _) in &list {
                    match driver.as_str() {
                        "destination" => found.destination.push(first.clone()),
                        "source" | "filter" | "parser" | "rewrite" => {
                            picked.push(format!("{driver}({first})"));
                        }
                        _ => {}
                    }
                }
                if !picked.is_empty() {
                    found.selector = Some(picked.join("; "));
                }
            }
            _ => {}
        }
        row(found.into_map());
    }
}

fn journal(text: &str, program: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let mut found = Found {
            form: "setting",
            name: Some(key.to_string()),
            value: Some(value.to_string()),
            line: index + 1,
            ..Found::default()
        };
        if program == "journald" && key == "Storage" {
            match value {
                "none" => found.concern.push("the journal is not kept".into()),
                "volatile" => found
                    .concern
                    .push("the journal is kept only in memory, and lost at restart".into()),
                _ => {}
            }
        }
        if program == "journal-upload" && key == "URL" {
            found.remote.push(value.to_string());
            found.destination.push(value.to_string());
        }
        row(found.into_map());
    }
}

impl Parser for LogConfig {
    fn artifact_id(&self) -> &'static str {
        "log_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let program = if path.contains("syslog-ng") {
                "syslog-ng"
            } else if path.contains("rsyslog") {
                "rsyslog"
            } else if path.contains("journal-upload") {
                "journal-upload"
            } else if path.contains("journal-remote") {
                "journal-remote"
            } else if path.contains("journald") {
                "journald"
            } else {
                "syslogd"
            };
            let mut row = |own: Map<String, Value>| {
                let mut entry = begin(source, FIELDS);
                entry.insert("program".into(), json!(program));
                entry.extend(own);
                entries.push(Value::Object(entry));
            };
            match program {
                "syslog-ng" => syslog_ng(&text, &mut row),
                "rsyslog" | "syslogd" => rsyslog(&text, &mut row),
                _ => journal(&text, program, &mut row),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        let entries = LogConfig.parse(&[source]).unwrap();
        assert_declared_fields("log_config", FIELDS, &entries);
        entries
    }

    #[test]
    fn rsyslog_legacy_and_rainerscript() {
        let entries = read(
            "/etc/rsyslog.conf",
            r#"# rsyslog
module(load="imuxsock")
module(load="imtcp")
input(type="imtcp" port="514")
$IncludeConfig /etc/rsyslog.d/*.conf
$FileCreateMode 0640
auth,authpriv.*			/var/log/auth.log
*.*;auth,authpriv.none		-/var/log/syslog
:programname, isequal, "sshd" ~
:msg, contains, "lab \"x\"" stop
*.* @@(o)192.0.2.9:6514
mail.* @192.0.2.10
& stop
if $programname == 'sudo' then /dev/null
if $msg contains 'x' then {
    action(type="omfwd" target="192.0.2.11" port="10514"
           protocol="tcp")
    action(type="omprog" binary="/tmp/.h")
}
ruleset(name="remote") {
    *.* /var/log/remote.log
}
*.emerg :omusrmsg:*
"#,
        );
        let rows: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["form"].as_str().unwrap().to_string(),
                    e["selector"].as_str().unwrap_or("").to_string(),
                    e["concern"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        assert_eq!(entries[0]["form"], "module");
        assert_eq!(entries[0]["setting"], "imuxsock");
        assert_eq!(entries[2]["form"], "input");
        assert_eq!(entries[2]["setting"], "imtcp");
        assert_eq!(entries[3]["form"], "include");
        assert_eq!(entries[3]["value"], "/etc/rsyslog.d/*.conf");
        assert_eq!(entries[3]["setting"], "/etc/rsyslog.d/*.conf");
        assert_eq!(entries[4]["setting"], "$FileCreateMode");
        assert_eq!(entries[5]["selector"], "auth,authpriv.*");
        assert_eq!(entries[5]["destination"], json!(["/var/log/auth.log"]));
        assert_eq!(entries[5]["line"], 7);
        assert_eq!(entries[6]["destination"], json!(["/var/log/syslog"]));
        assert_eq!(rows[7].1, ":programname, isequal, \"sshd\"");
        assert_eq!(rows[7].2, DISCARD);
        assert_eq!(rows[8].1, ":msg, contains, \"lab \\\"x\\\"\"");
        assert_eq!(rows[8].2, DISCARD);
        assert_eq!(entries[9]["remote"], json!(["192.0.2.9:6514"]));
        assert_eq!(entries[10]["remote"], json!(["192.0.2.10"]));
        assert_eq!(entries[11]["selector"], "mail.*");
        assert_eq!(rows[11].2, DISCARD);
        assert_eq!(entries[12]["selector"], "$programname == 'sudo'");
        assert_eq!(rows[12].2, DISCARD);
        assert_eq!(entries[13]["selector"], "$msg contains 'x'");
        assert_eq!(entries[13]["remote"], json!(["192.0.2.11:10514"]));
        assert_eq!(entries[13]["line"], 16);
        assert_eq!(
            entries[14]["concern"],
            "a program is run with each message; runs something from a folder anyone can write to"
        );
        assert_eq!(entries[15]["form"], "ruleset");
        assert_eq!(entries[16]["ruleset"], "remote");
        assert_eq!(entries[16]["destination"], json!(["/var/log/remote.log"]));
        assert_eq!(entries[17]["ruleset"], Value::Null);
        assert_eq!(entries[17]["destination"], json!(["users *"]));
        assert_eq!(entries.len(), 18);
    }

    #[test]
    fn syslog_ng_statements() {
        let entries = read(
            "/etc/syslog-ng/syslog-ng.conf",
            r#"@version: 4.3
@include "scl.conf"
# a comment; with a semicolon
options { chain_hostnames(off); flush_lines(0); };
source s_src { system(); internal(); };
destination d_auth { file("/var/log/auth.log"); };
destination d_lab { network("192.0.2.9" port(6514) transport("tcp")); };
destination d_run { program("/tmp/.h"); };
filter f_auth { facility(auth, authpriv); };
log { source(s_src); filter(f_auth); destination(d_auth); destination(d_lab); };
"#,
        );
        assert_eq!(entries[0]["form"], "version");
        assert_eq!(entries[0]["value"], "4.3");
        assert_eq!(entries[1]["form"], "include");
        assert_eq!(entries[1]["value"], "scl.conf");
        assert_eq!(entries[2]["form"], "options");
        assert_eq!(entries[2]["line"], 4);
        assert_eq!(entries[4]["setting"], "d_auth");
        assert_eq!(entries[4]["destination"], json!(["/var/log/auth.log"]));
        assert_eq!(entries[5]["remote"], json!(["192.0.2.9:6514"]));
        assert_eq!(
            entries[6]["concern"],
            "a program is run with each message; runs something from a folder anyone can write to"
        );
        assert_eq!(entries[8]["form"], "log");
        assert_eq!(entries[8]["selector"], "source(s_src); filter(f_auth)");
        assert_eq!(entries[8]["destination"], json!(["d_auth", "d_lab"]));
        assert_eq!(entries.len(), 9);
    }

    #[test]
    fn journal_settings() {
        let entries = read(
            "/etc/systemd/journald.conf.d/lab.conf",
            "[Journal]\n#Storage=auto\nStorage=volatile\nMaxRetentionSec=1h\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["program"], "journald");
        assert_eq!(entries[0]["setting"], "Storage");
        assert_eq!(
            entries[0]["concern"],
            "the journal is kept only in memory, and lost at restart"
        );
        let upload = read(
            "/etc/systemd/journal-upload.conf",
            "[Upload]\nURL=https://192.0.2.9:19532\n",
        );
        assert_eq!(upload[0]["remote"], json!(["https://192.0.2.9:19532"]));
    }
}
