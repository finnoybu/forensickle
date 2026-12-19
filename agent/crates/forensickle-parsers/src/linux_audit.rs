//! `auditd`: the Linux audit log, as `auditd` writes it. One entry for
//! each record. An event is often several records (the system call, what
//! was run, the folder, each file named), which share `serial`.
//!
//! Fields:
//!   line                the line's number in the file
//!   time                UTC epoch ms
//!   serial              the event's number, shared by its records
//!   node                the machine, where the log is set to name it
//!   type                `SYSCALL`, `EXECVE`, `PATH`, `USER_LOGIN`, ...
//!   pid, ppid
//!   audit_uid           who signed in, which `sudo` and `su` do not
//!                       change; 4294967295 is no one
//!   uid                 who the process runs as
//!   audit_user, user    their names, where the log gives them (its
//!                       `ENRICHED` format)
//!   session             the sign-in's number
//!   process, program    the process's short name (`comm`) and file (`exe`)
//!   command_line        what was run: `EXECVE`'s arguments joined with
//!                       spaces, `PROCTITLE`, or `sudo`'s command
//!   arguments           `EXECVE`'s arguments, each its own
//!   working_directory   `cwd`
//!   target              the file a `PATH` record names
//!   operation           `op`: `login`, `add_rule`, ...
//!   account             the account an action was for (`acct`), which for
//!                       a failed sign-in is the name tried
//!   address, host, terminal
//!   syscall, syscall_name
//!                       the call's number, and its name where given
//!   success             of `success` or `res`
//!   exit                what the call returned
//!   key                 the name of the rule that matched; several are
//!                       separated by commas
//!   fields              every other field of the record, as written
//!   names               every other name the enriched format adds
//!   unparsed            words of the record that are not fields, or the
//!                       whole line where it is not an audit record
//!
//! The kernel writes a text that has a space, a quote or anything not
//! plain ASCII in it as hexadecimal. It is given here as the text it is.

use std::io::{BufRead, BufReader};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::begin;
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

pub struct AuditLog;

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
    "time",
    "serial",
    "node",
    "type",
    "pid",
    "ppid",
    "audit_uid",
    "uid",
    "audit_user",
    "user",
    "session",
    "process",
    "program",
    "command_line",
    "arguments",
    "working_directory",
    "target",
    "operation",
    "account",
    "address",
    "host",
    "terminal",
    "syscall",
    "syscall_name",
    "success",
    "exit",
    "key",
    "fields",
    "names",
    "unparsed",
    "error",
];

/// What separates a record from the names the enriched format adds.
const ENRICHED: char = '\u{1d}';

/// Fields whose value is text from outside the audit system, written as
/// hexadecimal where it is not plain.
const TEXTS: &[&str] = &[
    "acct",
    "cmd",
    "comm",
    "cwd",
    "data",
    "dir",
    "exe",
    "file",
    "grp",
    "key",
    "name",
    "ocomm",
    "path",
    "proctitle",
    "unit",
    "vm",
    "watch",
];

struct Field {
    key: String,
    value: String,
    quoted: bool,
}

/// A record's `key=value` pairs, those inside `msg='...'` included, and
/// the words that are not pairs.
fn pairs(text: &str) -> (Vec<Field>, Vec<String>) {
    let mut out = Vec::new();
    let mut words = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let equals = rest.find('=').filter(|at| *at < end && *at > 0);
        let Some(equals) = equals else {
            words.push(rest[..end].to_string());
            rest = rest[end..].trim_start();
            continue;
        };
        let key = &rest[..equals];
        let after = &rest[equals + 1..];
        // What opens a value, and what closes it.
        let (value, quoted, next) = if let Some(inside) = after.strip_prefix('"') {
            let end = inside.find('"').unwrap_or(inside.len());
            (&inside[..end], true, inside.get(end + 1..).unwrap_or(""))
        } else if let Some(inside) = after.strip_prefix('\'') {
            let end = inside.rfind('\'').unwrap_or(inside.len());
            if key == "msg" {
                let (more, others) = pairs(&inside[..end]);
                out.extend(more);
                words.extend(others);
                rest = inside.get(end + 1..).unwrap_or("").trim_start();
                continue;
            }
            (&inside[..end], true, inside.get(end + 1..).unwrap_or(""))
        } else if after.starts_with('{') {
            let end = after.find('}').map_or(after.len(), |at| at + 1);
            (&after[..end], true, &after[end..])
        } else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            (&after[..end], false, &after[end..])
        };
        out.push(Field {
            key: key.to_string(),
            value: value.to_string(),
            quoted,
        });
        rest = next.trim_start();
    }
    (out, words)
}

/// The bytes a hexadecimal value stands for.
fn unhex(value: &str) -> Option<Vec<u8>> {
    let digits = value.as_bytes();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| {
            let digit = |byte: u8| (byte as char).to_digit(16);
            Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        })
        .collect()
}

/// The number of an `EXECVE` argument's field: `a1`, or `a1[0]` for a
/// piece of a long one.
fn argument(key: &str) -> Option<usize> {
    let number = key.strip_prefix('a')?;
    number
        .split_once('[')
        .map_or(number, |(number, _)| number)
        .parse()
        .ok()
}

/// A field's value as the text it is.
fn plain(field: &Field, encoded: bool) -> String {
    match unhex(&field.value).filter(|_| encoded && !field.quoted) {
        Some(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            match field.key.as_str() {
                // Its arguments end in a zero each.
                "proctitle" => text.trim_end_matches('\0').replace('\0', " "),
                "key" => text.replace('\u{1}', ","),
                _ => text.into_owned(),
            }
        }
        None => field.value.clone(),
    }
}

/// `type=X msg=audit(seconds.ms:serial): rest`.
fn head(line: &str) -> Option<(Option<&str>, &str, i64, u64, &str)> {
    let (node, line) = match line.strip_prefix("node=") {
        Some(rest) => {
            let (node, rest) = rest.split_once(' ')?;
            (Some(node), rest)
        }
        None => (None, line),
    };
    let (kind, rest) = line.strip_prefix("type=")?.split_once(' ')?;
    let (stamp, rest) = rest
        .trim_start()
        .strip_prefix("msg=audit(")?
        .split_once(')')?;
    let (time, serial) = stamp.split_once(':')?;
    let (seconds, thousandths) = time.split_once('.')?;
    let time = seconds
        .parse::<i64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(thousandths.parse().ok().filter(|ms| *ms < 1000)?)?;
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    Some((node, kind, time, serial.parse().ok()?, rest))
}

/// Puts a value under a key, making a list where there is one already.
fn add(map: &mut Map<String, Value>, key: &str, value: Value) {
    match map.get_mut(key) {
        Some(Value::Array(list)) => list.push(value),
        Some(before) => *before = json!([before.take(), value]),
        None => {
            map.insert(key.to_string(), value);
        }
    }
}

fn record(entry: &mut Map<String, Value>, line: &str) {
    let Some((node, kind, time, serial, rest)) = head(line) else {
        entry.insert("unparsed".into(), json!(line));
        return;
    };
    entry.insert("node".into(), json!(node));
    entry.insert("type".into(), json!(kind));
    entry.insert("time".into(), json!(time));
    entry.insert("serial".into(), json!(serial));
    let (body, added) = rest.split_once(ENRICHED).unwrap_or((rest, ""));
    let (found, mut words) = pairs(body);
    let mut fields = Map::new();
    let mut arguments: Vec<(usize, String)> = Vec::new();
    for field in &found {
        let key = field.key.as_str();
        if kind == "EXECVE" {
            if let Some(number) = argument(key) {
                let value = plain(field, true);
                match arguments.last_mut() {
                    Some((before, text)) if *before == number => text.push_str(&value),
                    _ => arguments.push((number, value)),
                }
                continue;
            }
        }
        let value = plain(field, TEXTS.contains(&key));
        let number = || value.parse::<i64>().map_or(json!(value), |n| json!(n));
        let (name, given) = match key {
            "pid" => ("pid", number()),
            "ppid" => ("ppid", number()),
            "auid" => ("audit_uid", number()),
            "uid" => ("uid", number()),
            "ses" => ("session", number()),
            "comm" => ("process", json!(value)),
            "exe" => ("program", json!(value)),
            "proctitle" | "cmd" => ("command_line", json!(value)),
            "cwd" => ("working_directory", json!(value)),
            "name" if kind == "PATH" => ("target", json!(value)),
            "op" => ("operation", json!(value)),
            "acct" => ("account", json!(value)),
            "addr" => ("address", json!(value)),
            "hostname" => ("host", json!(value)),
            "terminal" | "tty" => ("terminal", json!(value)),
            "syscall" => ("syscall", number()),
            "exit" => ("exit", number()),
            "key" => ("key", json!(value)),
            "success" | "res" => match value.as_str() {
                "yes" | "success" | "1" => ("success", json!(true)),
                "no" | "failed" | "0" => ("success", json!(false)),
                _ => ("", Value::Null),
            },
            _ => ("", Value::Null),
        };
        // `?` and `(null)` are how the log says there is nothing.
        if matches!(value.as_str(), "?" | "(null)") && !field.quoted && !name.is_empty() {
            continue;
        }
        if name.is_empty() || !entry[name].is_null() {
            add(&mut fields, key, json!(value));
        } else {
            entry.insert(name.into(), given);
        }
    }
    if !arguments.is_empty() {
        let list: Vec<String> = arguments.into_iter().map(|(_, text)| text).collect();
        entry.insert("command_line".into(), json!(list.join(" ")));
        entry.insert("arguments".into(), json!(list));
    }
    let (found, others) = pairs(added);
    words.extend(others);
    let mut names = Map::new();
    for field in found {
        let name = match field.key.as_str() {
            "AUID" => "audit_user",
            "UID" => "user",
            "SYSCALL" => "syscall_name",
            _ => "",
        };
        if name.is_empty() || !entry[name].is_null() {
            add(&mut names, &field.key, json!(field.value));
        } else {
            entry.insert(name.into(), json!(field.value));
        }
    }
    if !fields.is_empty() {
        entry.insert("fields".into(), Value::Object(fields));
    }
    if !names.is_empty() {
        entry.insert("names".into(), Value::Object(names));
    }
    if !words.is_empty() {
        entry.insert("unparsed".into(), json!(words.join(" ")));
    }
}

impl Parser for AuditLog {
    fn artifact_id(&self) -> &'static str {
        "auditd"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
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

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        let mut records = 0u64;
        for source in sources {
            let io = |e| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let reader = BufReader::new(source.open().map_err(io)?);
            for (number, line) in reader.split(b'\n').enumerate() {
                let line = line.map_err(io)?;
                let line = String::from_utf8_lossy(&line);
                let line = line.trim_end();
                if line.is_empty() {
                    continue;
                }
                let mut entry = begin(source, FIELDS);
                entry.insert("line".into(), json!(number + 1));
                record(&mut entry, line);
                sink(Value::Object(entry))?;
                records += 1;
            }
        }
        Ok(json!({ "records": records }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<Value> {
        let entries = AuditLog
            .parse(&[SourceFile::from_bytes(
                "/var/log/audit/audit.log",
                text.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("auditd", FIELDS, &entries);
        entries
    }

    #[test]
    fn a_command_run_is_given_with_who_ran_it() {
        let entries = read(
            "type=SYSCALL msg=audit(1700000000.054:138): arch=c000003e syscall=59 success=yes \
             exit=0 a0=5564 a1=74776F ppid=10 pid=11 auid=1000 uid=0 tty=(none) ses=3 comm=\"id\" \
             exe=\"/usr/bin/id\" key=\"watch\"\u{1d}ARCH=x86_64 SYSCALL=execve AUID=\"ada\" UID=\"root\"\n\
             type=EXECVE msg=audit(1700000000.054:138): argc=3 a0=\"/usr/bin/id\" a1=74776F20776F726473 a2_len=8 a2[0]=\"long\" a2[1]=\"tail\"\n\
             type=PROCTITLE msg=audit(1700000000.054:138): proctitle=2F7573722F62696E2F6964002D75\n\
             type=PATH msg=audit(1700000000.054:138): item=0 name=2F746D702FC3BC inode=7 nametype=DELETE\n",
        );
        let call = &entries[0];
        assert_eq!(call["time"], 1_700_000_000_054_i64);
        assert_eq!(call["serial"], 138);
        assert_eq!(
            (&call["audit_user"], &call["audit_uid"], &call["user"]),
            (&json!("ada"), &json!(1000), &json!("root"))
        );
        assert_eq!(call["syscall_name"], "execve");
        assert_eq!(call["success"], true);
        assert_eq!(call["key"], "watch");
        // A system call's own arguments are numbers, not texts.
        assert_eq!(call["fields"]["a1"], "74776F");
        assert_eq!(call["names"]["ARCH"], "x86_64");
        assert_eq!(
            entries[1]["arguments"],
            json!(["/usr/bin/id", "two words", "longtail"])
        );
        assert_eq!(entries[1]["command_line"], "/usr/bin/id two words longtail");
        assert_eq!(entries[1]["fields"]["a2_len"], "8");
        assert_eq!(entries[2]["command_line"], "/usr/bin/id -u");
        assert_eq!(entries[3]["target"], "/tmp/ü");
        assert_eq!(entries[3]["fields"]["nametype"], "DELETE");
    }

    #[test]
    fn sign_ins_and_sudo_are_read_from_inside_their_message() {
        let entries = read(
            "type=USER_LOGIN msg=audit(1700000000.000:1): pid=5 uid=0 auid=4294967295 ses=4294967295 \
             msg='op=login acct=28696E76616C6964207573657229 exe=\"/usr/sbin/sshd\" hostname=? \
             addr=192.0.2.7 terminal=sshd res=failed'\u{1d}UID=\"root\" AUID=\"unset\"\n\
             node=lab type=USER_CMD msg=audit(1700000000.001:2): pid=6 uid=1000 \
             msg='cwd=\"/home/ada\" cmd=6964202D75 terminal=? res=success'\n",
        );
        let failed = &entries[0];
        assert_eq!(failed["account"], "(invalid user)");
        assert_eq!(failed["address"], "192.0.2.7");
        assert_eq!(failed["success"], false);
        assert_eq!(failed["host"], Value::Null);
        assert_eq!(failed["audit_uid"], 4_294_967_295_i64);
        assert_eq!(entries[1]["node"], "lab");
        assert_eq!(entries[1]["command_line"], "id -u");
        assert_eq!(entries[1]["working_directory"], "/home/ada");
    }

    #[test]
    fn what_is_not_a_field_is_kept() {
        let entries = read(
            "type=AVC msg=audit(1700000000.000:1): avc:  denied  { read } for  pid=1 pid=2\n\
             type=SOCKADDR msg=audit(1700000000.000:1): saddr=0200\u{1d}SADDR={ saddr_fam=inet lport=22 }\n\
             cut off here\n",
        );
        assert_eq!(entries[0]["unparsed"], "avc: denied { read } for");
        assert_eq!(entries[0]["pid"], 1);
        assert_eq!(entries[0]["fields"]["pid"], "2");
        assert_eq!(entries[1]["names"]["SADDR"], "{ saddr_fam=inet lport=22 }");
        assert_eq!(entries[2]["unparsed"], "cut off here");
        assert_eq!(entries[2]["type"], Value::Null);
    }
}
