//! `fail2ban`: what fail2ban saw and did. It watches a machine's logs
//! for failed sign-ins and blocks the addresses they come from, so its
//! own log is a ready list of who attacked, when, and against which
//! service; its database keeps the blocks themselves, each with the
//! log lines that earned it.
//!
//! One entry for each record of the log, and one for each row of the
//! database's tables of blocks and jails:
//!   record          `log` for a record of the log; from the database
//!                   `ban` (a block it made), `banned_address` (an
//!                   address as it stands now, with how often it has
//!                   been blocked) or `jail`
//!   line            a log record's first line, from 1
//!   timestamp       UTC epoch ms: when a block in the database began
//!   time_written    a log record's time as written: local time
//!   component, pid, level
//!                   of a log record (`fail2ban.actions`, `NOTICE`)
//!   jail            the rule set, named for the service it guards
//!   action          `Found` (a failed sign-in seen), `Ban`, `Unban`,
//!                   `Restore Ban`, `Ignore`, `already banned`
//!   ip              the address
//!   ban_seconds, ban_count
//!                   how long a block is for, and which block of that
//!                   address it is
//!   message         the log record after its level
//!   details         of a block in the database, what earned it: the
//!                   log lines matched and how many failures
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::log_lines::{add_line, dated, flush, put, read_log, Entry, Lines, NO_FORM};
use crate::mac_startup::begin;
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
    "timestamp",
    "time_written",
    "component",
    "pid",
    "level",
    "jail",
    "action",
    "ip",
    "ban_seconds",
    "ban_count",
    "message",
    "details",
    "error",
];

/// `2026-12-26 15:40:39,358 fail2ban.actions        [4001]: NOTICE
/// [sshd] Ban 192.0.2.77`
fn record(text: &str, entry: &mut Entry) -> bool {
    if !dated(text) {
        return false;
    }
    let end = text[19..].find(' ').map_or(text.len(), |at| at + 19);
    put(entry, "time_written", &text[..end]);
    let rest = text[end..].trim_start();
    let Some((component, rest)) = rest.split_once(' ') else {
        return false;
    };
    put(entry, "component", component);
    let Some((pid, rest)) = rest
        .trim_start()
        .strip_prefix('[')
        .and_then(|r| r.split_once("]: "))
    else {
        return false;
    };
    put(entry, "pid", pid.parse::<i64>().ok());
    let (level, message) = rest.split_once(' ').unwrap_or((rest, ""));
    put(entry, "level", level);
    let message = message.trim_start();
    put(entry, "message", message);
    let Some((jail, rest)) = message.strip_prefix('[').and_then(|m| m.split_once("] ")) else {
        return true;
    };
    put(entry, "jail", jail);
    let words: Vec<&str> = rest.split_whitespace().collect();
    match words[..] {
        [action @ ("Ban" | "Unban" | "Found" | "Ignore"), ip, ..] => {
            put(entry, "action", action);
            put(entry, "ip", ip);
        }
        ["Restore", "Ban", ip, ..] => {
            put(entry, "action", "Restore Ban");
            put(entry, "ip", ip);
        }
        [ip, "already", "banned", ..] => {
            put(entry, "action", "already banned");
            put(entry, "ip", ip);
        }
        _ => {}
    }
    true
}

#[derive(Default)]
struct Log {
    pending: Option<Entry>,
}

impl Lines for Log {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let mut entry = new(number);
        if record(text, &mut entry) {
            flush(&mut self.pending, out);
            self.pending = Some(entry);
        } else if let Some(held) = self.pending.as_mut() {
            // The rest of an error that runs over several lines.
            add_line(held, "message", text);
        } else {
            put(&mut entry, "message", text);
            put(&mut entry, "error", NO_FORM);
            out.push(entry);
        }
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        flush(&mut self.pending, out);
    }
}

/// The database's rows, as entries.
fn database(
    sources: &[SourceFile],
    source: &SourceFile,
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<u64, ParseError> {
    let new = |kind: &str| {
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "record", kind);
        entry
    };
    let opened = match crate::sqlite::open_beside(sources, source)? {
        Ok(opened) => opened,
        Err(why) => {
            let mut entry = begin(source, FIELDS);
            put(&mut entry, "error", why);
            sink(Value::Object(entry))?;
            return Ok(1);
        }
    };
    let mut entries = Vec::new();
    let mut failures = Vec::new();
    for (table, kind) in [
        ("jails", "jail"),
        ("bans", "ban"),
        ("bips", "banned_address"),
    ] {
        if !opened.has_table(table) {
            continue;
        }
        let read = opened.rows(table, &mut |_, row| {
            let mut entry = new(kind);
            if kind == "jail" {
                put(&mut entry, "jail", row.string("name"));
                put(
                    &mut entry,
                    "details",
                    json!({"enabled": row.integer("enabled")}),
                );
            } else {
                put(&mut entry, "jail", row.string("jail"));
                put(&mut entry, "ip", row.string("ip"));
                put(
                    &mut entry,
                    "timestamp",
                    row.integer("timeofban").map(|seconds| seconds * 1000),
                );
                put(&mut entry, "ban_seconds", row.integer("bantime"));
                put(&mut entry, "ban_count", row.integer("bancount"));
                if let Some(data) = row.string("data") {
                    let read = serde_json::from_str::<Value>(&data).unwrap_or(json!(data));
                    put(&mut entry, "details", read);
                }
            }
            entries.push(entry);
            Ok(())
        });
        if let Err(why) = read {
            failures.push(format!("{table}: {why}"));
        }
    }
    let mut count = 0;
    for entry in entries {
        count += 1;
        sink(Value::Object(entry))?;
    }
    for why in failures {
        count += 1;
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "error", why);
        sink(Value::Object(entry))?;
    }
    Ok(count)
}

pub struct Fail2ban;

impl Parser for Fail2ban {
    fn artifact_id(&self) -> &'static str {
        "fail2ban"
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

    /// The database is read with the files kept beside it.
    fn together(&self) -> bool {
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
        let (mut records, mut unread, mut rows) = (0u64, 0u64, 0u64);
        for source in sources {
            let path = source.original_path.as_str();
            if crate::sqlite::is_side_file(path) {
                continue;
            }
            if path.contains(".sqlite") {
                rows += database(sources, source, sink)?;
                continue;
            }
            let new = |number: u64| {
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "record", "log");
                put(&mut entry, "line", number);
                entry
            };
            let (read, failed) = read_log(source, &mut Log::default(), &new, sink)?;
            records += read;
            unread += failed;
        }
        Ok(json!({"records": records, "not_read": unread, "database_rows": rows}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::{build, Value as Cell};

    fn read(sources: Vec<SourceFile>) -> Vec<Value> {
        Fail2ban.parse(&sources).unwrap()
    }

    #[test]
    fn the_log_of_failures_seen_and_addresses_blocked() {
        let log = "2026-03-04 09:10:11,966 fail2ban.server         [4001]: INFO    Starting Fail2ban v1.1.0\n\
                   2026-03-04 09:10:11,981 fail2ban.filter         [4001]: INFO      maxLines: 1\n\
                   2026-03-04 09:10:12,100 fail2ban.filter         [4001]: INFO    [sshd] Found 192.0.2.77 - 2026-03-04 09:10:12\n\
                   2026-03-04 09:10:13,358 fail2ban.actions        [4001]: NOTICE  [sshd] Ban 192.0.2.77\n\
                   2026-03-04 09:10:14,000 fail2ban.actions        [4001]: NOTICE  [sshd] 192.0.2.77 already banned\n\
                   2026-03-04 09:20:13,642 fail2ban.actions        [4001]: NOTICE  [sshd] Unban 192.0.2.77\n\
                   2026-03-04 09:30:00,000 fail2ban.actions        [4001]: NOTICE  [sshd] Restore Ban 198.51.100.23\n\
                   2026-03-04 09:30:01,000 fail2ban.actions        [4001]: ERROR   Failed to execute ban jail 'sshd' action\n\
                   Traceback (most recent call last):\n\
                   2026-03-04 09:30:02,000 fail2ban.actions        [4001]: NOTICE  [sshd] Flush ticket(s) with nftables\n";
        let entries = read(vec![SourceFile::from_bytes(
            "/var/log/fail2ban.log",
            log.as_bytes().to_vec(),
        )]);
        assert_eq!(entries.len(), 9);
        let start = &entries[0];
        assert_eq!(start["record"], "log");
        assert_eq!(start["line"], 1);
        assert_eq!(start["time_written"], "2026-03-04 09:10:11,966");
        assert_eq!(start["component"], "fail2ban.server");
        assert_eq!(start["pid"], 4001);
        assert_eq!(start["level"], "INFO");
        assert_eq!(start["message"], "Starting Fail2ban v1.1.0");
        assert_eq!(start["jail"], Value::Null);
        assert_eq!(entries[1]["message"], "maxLines: 1");
        let found = &entries[2];
        assert_eq!(found["jail"], "sshd");
        assert_eq!(found["action"], "Found");
        assert_eq!(found["ip"], "192.0.2.77");
        assert_eq!(entries[3]["action"], "Ban");
        assert_eq!(entries[3]["level"], "NOTICE");
        assert_eq!(entries[4]["action"], "already banned");
        assert_eq!(entries[4]["ip"], "192.0.2.77");
        assert_eq!(entries[5]["action"], "Unban");
        assert_eq!(entries[6]["action"], "Restore Ban");
        assert_eq!(entries[6]["ip"], "198.51.100.23");
        assert!(entries[7]["message"]
            .as_str()
            .unwrap()
            .ends_with("\nTraceback (most recent call last):"));
        assert_eq!(entries[8]["jail"], "sshd");
        assert_eq!(entries[8]["action"], Value::Null);
        assert!(entries.iter().all(|e| e["error"].is_null()));
    }

    #[test]
    fn the_databases_blocks_with_what_earned_them() {
        let bans = "CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, \
                    bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)";
        let bips =
            "CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, \
                    bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)";
        let text = |s: &str| Cell::Text(s.into());
        let data = build::database(&[
            (
                "jails",
                "CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1)",
                vec![(1, vec![text("sshd"), Cell::Integer(1)])],
            ),
            (
                "bans",
                bans,
                vec![(
                    1,
                    vec![
                        text("sshd"),
                        text("192.0.2.77"),
                        Cell::Integer(1_772_615_411),
                        Cell::Integer(600),
                        Cell::Integer(2),
                        text(
                            r#"{"matches": ["Mar 04 09:10:11 sshd[9]: Invalid user ada from 192.0.2.77"], "failures": 5}"#,
                        ),
                    ],
                )],
            ),
            (
                "bips",
                bips,
                vec![(
                    1,
                    vec![
                        text("192.0.2.77"),
                        text("sshd"),
                        Cell::Integer(1_772_615_411),
                        Cell::Integer(600),
                        Cell::Integer(2),
                        Cell::Null,
                    ],
                )],
            ),
        ]);
        let entries = read(vec![
            SourceFile::from_bytes("/var/lib/fail2ban/fail2ban.sqlite3", data),
            SourceFile::from_bytes("/var/lib/fail2ban/fail2ban.sqlite3-journal", vec![0u8; 4]),
        ]);
        assert_eq!(entries.len(), 3, "{entries:#?}");
        assert_eq!(entries[0]["record"], "jail");
        assert_eq!(entries[0]["jail"], "sshd");
        assert_eq!(entries[0]["details"]["enabled"], 1);
        let ban = &entries[1];
        assert_eq!(ban["record"], "ban");
        assert_eq!(ban["jail"], "sshd");
        assert_eq!(ban["ip"], "192.0.2.77");
        assert_eq!(ban["timestamp"], json!(1_772_615_411_000i64));
        assert_eq!(ban["ban_seconds"], 600);
        assert_eq!(ban["ban_count"], 2);
        assert_eq!(ban["details"]["failures"], 5);
        assert!(ban["details"]["matches"][0]
            .as_str()
            .unwrap()
            .contains("Invalid user ada"));
        assert_eq!(ban["line"], Value::Null);
        let standing = &entries[2];
        assert_eq!(standing["record"], "banned_address");
        assert_eq!(standing["ip"], "192.0.2.77");
        assert_eq!(standing["details"], Value::Null);
    }

    #[test]
    fn a_file_that_is_no_database_says_so() {
        let entries = read(vec![SourceFile::from_bytes(
            "/var/lib/fail2ban/fail2ban.sqlite3",
            b"not a database".to_vec(),
        )]);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
    }
}
