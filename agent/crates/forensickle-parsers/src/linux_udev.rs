//! `udev_rules`: the rules udev applies as devices appear, change and go.
//! A rule can run a program as root (`RUN+=`), at every start and each
//! time a matching device is plugged in, which makes it a known place to
//! stay on a machine.
//!
//! udev reads the `.rules` files of `/etc/udev/rules.d`,
//! `/run/udev/rules.d`, `/usr/local/lib/udev/rules.d` and
//! `/usr/lib/udev/rules.d` (or `/lib/udev/rules.d`), in that order of
//! weight: a file in an earlier folder replaces one of the same name in a
//! later one, and an empty file or a link to `/dev/null` turns it off.
//!
//! One entry for each rule (a line, with those it continues with `\`):
//!   line                where the rule starts, from 1
//!   matches             each comparison, as written (`SUBSYSTEM=="usb"`)
//!   actions             each assignment, as written (`MODE="0666"`)
//!   runs                what `RUN` asks for, as written: a program run
//!                       as root once the event is handled, or with
//!                       `RUN{builtin}` one of udev's own
//!   programs            what `PROGRAM` and `IMPORT{program}` run as the
//!                       rule is tested
//!   label, goto         a `LABEL` the rule sets and a `GOTO` it jumps to
//!   overridden_by       the file of the same name in a weightier folder
//!                       that replaces this one; empty for one in effect
//!   text                the rule as written
//!   error               what could not be read
//!
//! An empty file gives one entry with `overrides`, the file it turns off.
//! A file of `/lib/udev/rules.d` with the same bytes as the one of the
//! same name in `/usr/lib/udev/rules.d` (where `/lib` is a link to it) is
//! read once.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, text_of};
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
    "matches",
    "actions",
    "runs",
    "programs",
    "label",
    "goto",
    "overridden_by",
    "overrides",
    "text",
    "error",
];

/// The folders udev reads, weightiest first. `/lib` is `/usr/lib` on
/// most systems, and weighs the same.
const FOLDERS: &[&str] = &[
    "/etc/udev/rules.d/",
    "/run/udev/rules.d/",
    "/usr/local/lib/udev/rules.d/",
    "/usr/lib/udev/rules.d/",
    "/lib/udev/rules.d/",
];

fn weight(path: &str) -> usize {
    FOLDERS
        .iter()
        .position(|folder| path.starts_with(folder))
        .map_or(FOLDERS.len(), |at| at.min(3))
}

/// One `KEY{attribute}OP"value"` of a rule.
#[derive(Debug, PartialEq)]
struct Pair {
    key: String,
    op: String,
    value: String,
}

/// The pairs of a rule, as udev splits them: separated by commas and
/// spaces, with spaces allowed around the operator, each value in double
/// quotes (with `e` before them, escapes such as `\n` read; otherwise only
/// `\"` and `\\`).
fn pairs(rule: &str) -> Result<Vec<Pair>, String> {
    let bytes = rule.as_bytes();
    let mut at = 0;
    let mut found = Vec::new();
    loop {
        while at < bytes.len() && (bytes[at] == b',' || bytes[at].is_ascii_whitespace()) {
            at += 1;
        }
        if at >= bytes.len() {
            return Ok(found);
        }
        let start = at;
        while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
            at += 1;
        }
        if at < bytes.len() && bytes[at] == b'{' {
            let close = rule[at..]
                .find('}')
                .ok_or_else(|| format!("no closing brace after {}", &rule[start..]))?;
            at += close + 1;
        }
        let key = rule[start..at].to_string();
        if key.is_empty() {
            return Err(format!("no key at: {}", &rule[start..]));
        }
        // udev allows spaces around the operator: `ENV{x} = "y"`.
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let op = ["==", "!=", "+=", "-=", ":=", "="]
            .into_iter()
            .find(|op| rule[at..].starts_with(op))
            .ok_or_else(|| format!("no operator after {key}"))?;
        at += op.len();
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let escapes = bytes.get(at) == Some(&b'e');
        if escapes {
            at += 1;
        }
        if bytes.get(at) != Some(&b'"') {
            return Err(format!("the value of {key} is not in quotes"));
        }
        at += 1;
        let mut value = String::new();
        let mut closed = false;
        let mut chars = rule[at..].char_indices();
        while let Some((offset, c)) = chars.next() {
            match c {
                '"' => {
                    at += offset + 1;
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some((_, '"')) => value.push('"'),
                    Some((_, '\\')) => value.push('\\'),
                    Some((_, 'n')) if escapes => value.push('\n'),
                    Some((_, 't')) if escapes => value.push('\t'),
                    Some((_, other)) => {
                        value.push('\\');
                        value.push(other);
                    }
                    None => value.push('\\'),
                },
                c => value.push(c),
            }
        }
        if !closed {
            return Err(format!("the value of {key} has no closing quote"));
        }
        found.push(Pair {
            key,
            op: op.to_string(),
            value,
        });
    }
}

/// The rules of a file: each with the line it starts on, continued lines
/// joined.
fn rules(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut held: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let (start, mut so_far) = held.take().unwrap_or((index + 1, String::new()));
        let trimmed = line.trim_start();
        if so_far.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(head) = trimmed.strip_suffix('\\') {
            so_far.push_str(head);
            held = Some((start, so_far));
            continue;
        }
        so_far.push_str(trimmed);
        found.push((start, so_far.trim_end().to_string()));
    }
    if let Some((start, so_far)) = held {
        found.push((start, so_far.trim_end().to_string()));
    }
    found
}

fn describe(rule: &str, entry: &mut Map<String, Value>) {
    entry.insert("text".into(), json!(rule));
    let found = match pairs(rule) {
        Ok(found) => found,
        Err(why) => {
            entry.insert("error".into(), json!(why));
            return;
        }
    };
    let (mut matches, mut actions, mut runs, mut programs) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for pair in &found {
        let written = format!("{}{}\"{}\"", pair.key, pair.op, pair.value);
        if pair.key == "LABEL" {
            entry.insert("label".into(), json!(pair.value));
        } else if pair.key == "GOTO" {
            entry.insert("goto".into(), json!(pair.value));
        }
        if pair.key == "RUN" || pair.key.starts_with("RUN{") {
            let kind = pair.key.strip_prefix("RUN").unwrap_or_default();
            runs.push(format!("{kind}{}", pair.value));
        }
        if pair.key == "PROGRAM" || pair.key == "IMPORT{program}" {
            programs.push(pair.value.clone());
        }
        if pair.op == "==" || pair.op == "!=" {
            matches.push(written);
        } else {
            actions.push(written);
        }
    }
    entry.insert("matches".into(), json!(matches));
    entry.insert("actions".into(), json!(actions));
    entry.insert("runs".into(), json!(runs));
    entry.insert("programs".into(), json!(programs));
}

pub struct UdevRules;

impl Parser for UdevRules {
    fn artifact_id(&self) -> &'static str {
        "udev_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let name_of = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
        // The file in effect for each name: the weightiest.
        let in_effect = |name: &str| {
            sources
                .iter()
                .filter(|source| name_of(&source.original_path) == name)
                .min_by_key(|source| weight(&source.original_path))
                .map(|source| source.original_path.clone())
        };
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let name = name_of(path);
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(why.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            // `/lib/udev/rules.d` through a link to `/usr/lib`: read once.
            if let Some(rest) = path.strip_prefix("/lib/udev/rules.d/") {
                let twin = format!("/usr/lib/udev/rules.d/{rest}");
                if let Some(other) = sources.iter().find(|s| s.original_path == twin) {
                    if text_of(other).ok().as_deref() == Some(text.as_str()) {
                        continue;
                    }
                }
            }
            let winner =
                in_effect(&name).filter(|winner| winner != path && weight(winner) < weight(path));
            let found = rules(&text);
            if found.is_empty() {
                let mut entry = begin(source, FIELDS);
                let hidden: Vec<String> = sources
                    .iter()
                    .filter(|other| {
                        name_of(&other.original_path) == name
                            && weight(&other.original_path) > weight(path)
                    })
                    .map(|other| other.original_path.clone())
                    .collect();
                entry.insert("overrides".into(), json!(hidden));
                entry.insert("overridden_by".into(), json!(winner));
                entries.push(Value::Object(entry));
                continue;
            }
            for (line, rule) in found {
                let mut entry = begin(source, FIELDS);
                entry.insert("line".into(), json!(line));
                entry.insert("overridden_by".into(), json!(winner));
                describe(&rule, &mut entry);
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_give_what_they_match_and_run_and_which_file_wins() {
        let lab = "# made up\n\
ACTION==\"add\", SUBSYSTEM==\"usb\", ATTR{idVendor}==\"1d6b\", \\\n  RUN+=\"/tmp/.x/run.sh %k\"\n\
\n\
KERNEL==\"sd*\", PROGRAM = \"/bin/lab-id %k\", IMPORT{program}=\"lab-probe\", RUN{builtin}+=\"kmod load lab\", ENV{LAB}=e\"a\\nb\", GOTO=\"lab_end\"\n\
LABEL=\"lab_end\"\n\
KERNEL==\"broken\n";
        let shipped = "SUBSYSTEM==\"usb\", MODE=\"0664\"\n";
        let entries = UdevRules
            .parse(&[
                SourceFile::from_bytes("/etc/udev/rules.d/99-lab.rules", lab.as_bytes().to_vec()),
                SourceFile::from_bytes(
                    "/usr/lib/udev/rules.d/50-usb.rules",
                    shipped.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/lib/udev/rules.d/50-usb.rules",
                    shipped.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes("/etc/udev/rules.d/50-usb.rules", Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields("udev_rules", FIELDS, &entries);
        assert_eq!(entries.len(), 6);
        let first = &entries[0];
        assert_eq!(first["line"], 2);
        assert_eq!(
            first["matches"],
            json!([
                "ACTION==\"add\"",
                "SUBSYSTEM==\"usb\"",
                "ATTR{idVendor}==\"1d6b\""
            ])
        );
        assert_eq!(first["runs"], json!(["/tmp/.x/run.sh %k"]));
        assert_eq!(first["overridden_by"], Value::Null);
        let second = &entries[1];
        assert_eq!(second["line"], 5);
        assert_eq!(second["programs"], json!(["/bin/lab-id %k", "lab-probe"]));
        assert_eq!(second["runs"], json!(["{builtin}kmod load lab"]));
        assert!(second["actions"]
            .as_array()
            .unwrap()
            .contains(&json!("ENV{LAB}=\"a\nb\"")));
        assert_eq!(second["goto"], "lab_end");
        assert_eq!(entries[2]["label"], "lab_end");
        assert!(entries[3]["error"].is_string());
        // The shipped file, replaced by the empty one in /etc; its copy
        // through /lib is read once.
        assert_eq!(entries[4]["path"], "/usr/lib/udev/rules.d/50-usb.rules");
        assert_eq!(
            entries[4]["overridden_by"],
            "/etc/udev/rules.d/50-usb.rules"
        );
        assert_eq!(entries[5]["path"], "/etc/udev/rules.d/50-usb.rules");
        assert_eq!(
            entries[5]["overrides"],
            json!([
                "/usr/lib/udev/rules.d/50-usb.rules",
                "/lib/udev/rules.d/50-usb.rules"
            ])
        );
    }
}
