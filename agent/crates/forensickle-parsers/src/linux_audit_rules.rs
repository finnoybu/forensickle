//! `audit_rules`: what the Linux audit daemon is set to watch, and how.
//! The rules it loads as it starts (`/etc/audit/audit.rules`, which
//! `augenrules` writes from the files of `/etc/audit/rules.d`, and those
//! files), the daemon's settings (`auditd.conf`), and those of the
//! programs it hands events to (`plugins.d`, `audisp-remote.conf`). A rule
//! taken away, or the log sent nowhere, is how watching is stopped. What
//! the kernel has loaded now may differ: `auditctl` changes it without
//! touching a file.
//!
//! By `record` (with the fields of the file, `line`, and `text` as
//! written):
//!   `rule`     a line of a rules file, by `rule_kind`:
//!              `watch` (`-w`): `watched` (the file or folder),
//!                `permissions` (`r`, `w`, `x`, `a`: read, write, run,
//!                change of its attributes; all four where none are
//!                given) and `key`
//!              `remove_watch` (`-W`), the same
//!              `syscall` (`-a`, `-A` to put it first) and `remove`
//!                (`-d`): `action` (`always,exit`, `never,exclude`, as
//!                written), `syscalls` (`-S`, each its own), `filters`
//!                (`-F` and `-C`, each as written: `arch=b64`,
//!                `auid>=1000`) and `key` (`-k`, or `-F key=`)
//!              `control`: `option` and `value`, such as `-D` (take every
//!                rule away), `-b` (how many events may wait), `-f` (what
//!                to do when they cannot be kept: 0 nothing, 1 say so, 2
//!                stop the machine), `-e` (1 on, 0 off, 2 locked until the
//!                machine starts again), `-r`, `--backlog_wait_time`,
//!                `--loginuid-immutable`, `-i` and `-c` (go on past a rule
//!                that fails)
//!   `setting`  a line of a settings file: `option` and `value`
//! A word a rule has that is not read is in `error`, and the rule is
//! given as far as it was read.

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
    "record",
    "line",
    "text",
    "rule_kind",
    "watched",
    "permissions",
    "action",
    "syscalls",
    "filters",
    "key",
    "option",
    "value",
    "error",
];

pub struct AuditRules;

impl Parser for AuditRules {
    fn artifact_id(&self) -> &'static str {
        "audit_rules"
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
            let text = match text_of(source) {
                Ok(text) => text,
                Err(error) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(error.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            let rules = file_name(&source.original_path).ends_with(".rules");
            for (at, line) in text.lines().enumerate() {
                let said = line.trim();
                if said.is_empty() || said.starts_with('#') {
                    continue;
                }
                let mut entry = begin(source, FIELDS);
                entry.insert("line".into(), json!(at + 1));
                entry.insert("text".into(), json!(line));
                if rules {
                    entry.insert("record".into(), json!("rule"));
                    rule(&mut entry, said);
                } else {
                    entry.insert("record".into(), json!("setting"));
                    if let Some((option, value)) = said.split_once('=') {
                        entry.insert("option".into(), json!(option.trim()));
                        entry.insert("value".into(), json!(value.trim()));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// What a rule says, word by word, as `auditctl` reads it.
fn rule(entry: &mut Map<String, Value>, line: &str) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (mut syscalls, mut filters, mut keys) = (Vec::new(), Vec::new(), Vec::new());
    let mut kind = None;
    let mut not_read = Vec::new();
    let mut at = 0;
    while at < words.len() {
        let word = words[at];
        // `-k key` and `-kkey` are the same.
        let (option, joined) = match word.strip_prefix("--") {
            Some(_) => match word.split_once('=') {
                Some((option, value)) => (option, Some(value)),
                None => (word, None),
            },
            None if word.starts_with('-') && word.len() > 2 => (&word[..2], Some(&word[2..])),
            None => (word, None),
        };
        let takes = matches!(
            option,
            "-w" | "-W"
                | "-p"
                | "-k"
                | "-a"
                | "-A"
                | "-d"
                | "-S"
                | "-F"
                | "-C"
                | "-b"
                | "-f"
                | "-e"
                | "-r"
                | "--backlog_wait_time"
                | "--reset-lost"
        );
        let value = if takes && joined.is_none() {
            at += 1;
            words.get(at).copied()
        } else {
            joined
        };
        at += 1;
        let mut set = |field: &str, value: Option<&str>| {
            if let Some(value) = value {
                entry.insert(field.into(), json!(value));
            }
        };
        match option {
            "-w" | "-W" => {
                kind = Some(if option == "-w" {
                    "watch"
                } else {
                    "remove_watch"
                });
                set("watched", value);
            }
            "-p" => set("permissions", value),
            "-k" => keys.extend(value),
            "-a" | "-A" | "-d" => {
                kind = Some(if option == "-d" { "remove" } else { "syscall" });
                set("action", value);
            }
            "-S" => syscalls.extend(value.into_iter().flat_map(|names| names.split(','))),
            "-F" | "-C" => match value.and_then(|value| value.strip_prefix("key=")) {
                Some(key) => keys.push(key),
                None => filters.extend(value),
            },
            _ if option.starts_with('-') && kind.is_none() => {
                kind = Some("control");
                set("option", Some(option));
                set("value", value);
            }
            _ => not_read.push(word),
        }
    }
    let kind = kind.unwrap_or("control");
    entry.insert("rule_kind".into(), json!(kind));
    if kind == "watch" && entry.get("permissions").is_none_or(Value::is_null) {
        entry.insert("permissions".into(), json!("rwxa"));
    }
    if !syscalls.is_empty() {
        entry.insert("syscalls".into(), json!(syscalls));
    }
    if !filters.is_empty() {
        entry.insert("filters".into(), json!(filters));
    }
    if !keys.is_empty() {
        entry.insert("key".into(), json!(keys.join(",")));
    }
    if !not_read.is_empty() {
        entry.insert(
            "error".into(),
            json!(format!("not read: {}", not_read.join(" "))),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(path: &str, text: &str) -> Vec<Value> {
        let entries = AuditRules
            .parse(&[SourceFile::from_bytes(path, text.as_bytes().to_vec())])
            .unwrap();
        crate::assert_declared_fields("audit_rules", FIELDS, &entries);
        entries
    }

    #[test]
    fn each_rule_is_given_with_what_it_watches() {
        let entries = parse(
            "/etc/audit/rules.d/lab.rules",
            "## made up\n\
             -D\n\
             -b 8192\n\
             --backlog_wait_time 60000\n\
             -w /etc/shadow -p wa -k identity\n\
             -w /etc/sudoers.d/\n\
             -a always,exit -F arch=b64 -S execve,execveat -S open -F auid>=1000 -F key=exec -k run\n\
             -a never,exclude -F msgtype=CWD\n\
             -d always,exit -S all\n\
             -W /tmp -kgone\n\
             -e 2\n\
             -w /etc/passwd -p wa odd\n",
        );
        assert_eq!(entries.len(), 11);
        assert_eq!(entries[0]["rule_kind"], "control");
        assert_eq!(entries[0]["option"], "-D");
        assert_eq!(entries[0]["line"], 2);
        assert_eq!(
            (&entries[1]["option"], &entries[1]["value"]),
            (&json!("-b"), &json!("8192"))
        );
        assert_eq!(entries[2]["option"], "--backlog_wait_time");
        assert_eq!(entries[2]["value"], "60000");
        assert_eq!(entries[3]["rule_kind"], "watch");
        assert_eq!(entries[3]["watched"], "/etc/shadow");
        assert_eq!(entries[3]["permissions"], "wa");
        assert_eq!(entries[3]["key"], "identity");
        assert_eq!(entries[4]["permissions"], "rwxa");
        assert_eq!(entries[5]["rule_kind"], "syscall");
        assert_eq!(entries[5]["action"], "always,exit");
        assert_eq!(
            entries[5]["syscalls"],
            json!(["execve", "execveat", "open"])
        );
        assert_eq!(entries[5]["filters"], json!(["arch=b64", "auid>=1000"]));
        assert_eq!(entries[5]["key"], "exec,run");
        assert_eq!(entries[6]["action"], "never,exclude");
        assert_eq!(entries[7]["rule_kind"], "remove");
        assert_eq!(entries[8]["rule_kind"], "remove_watch");
        assert_eq!(entries[8]["key"], "gone");
        assert_eq!(entries[9]["value"], "2");
        assert_eq!(entries[10]["watched"], "/etc/passwd");
        assert_eq!(entries[10]["error"], "not read: odd");
    }

    #[test]
    fn settings_are_given_by_name() {
        let entries = parse(
            "/etc/audit/auditd.conf",
            "# made up\nlog_file = /var/log/audit/audit.log\nwrite_logs=no\nodd line\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "setting");
        assert_eq!(entries[0]["option"], "log_file");
        assert_eq!(entries[0]["value"], "/var/log/audit/audit.log");
        assert_eq!(entries[1]["value"], "no");
        assert_eq!(entries[2]["option"], Value::Null);
        assert_eq!(entries[2]["text"], "odd line");
    }
}
