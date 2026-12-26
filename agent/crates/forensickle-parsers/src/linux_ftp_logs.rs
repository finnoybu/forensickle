//! `ftp_server_logs`: what an FTP server on Linux wrote of who
//! connected, who signed in or was refused, and each file sent or
//! taken: vsftpd's own log, and the transfer log in the form FTP
//! servers have shared since wu-ftpd (`xferlog`).
//!
//! One entry for each line:
//!   line            the line's number in its file, from 1
//!   log             `vsftpd` for a line in its own form, `xferlog` for
//!                   one in the shared form, whichever file it is in
//!   time_written    the time as written: local time, no zone
//!   pid             the process (vsftpd)
//!   user            the account. In the shared form an anonymous
//!                   visitor's is the password given, by custom an
//!                   email address
//!   client          the address the other side connected from
//!   action          `CONNECT`, `LOGIN`, `DOWNLOAD`, `UPLOAD`,
//!                   `DELETE`, `MKDIR`..., or `FTP command` and
//!                   `FTP response` where vsftpd logs the conversation
//!   status          vsftpd's `OK` or `FAIL`; in the shared form
//!                   `complete` or `incomplete`
//!   command, response
//!                   what the client sent and the server answered
//!   target          the file or folder
//!   bytes, rate     a transfer's size and vsftpd's speed for it
//!   duration_seconds, transfer_type, access, service
//!                   of the shared form: how long, `ascii` or
//!                   `binary`, `anonymous`, `guest` or `real`, and the
//!                   service's name
//!   message         the line after what is above
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::log_lines::{put, read_log, Entry, Lines, NO_FORM};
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
    "line",
    "log",
    "time_written",
    "pid",
    "user",
    "client",
    "action",
    "status",
    "command",
    "response",
    "target",
    "bytes",
    "rate",
    "duration_seconds",
    "transfer_type",
    "access",
    "service",
    "message",
    "error",
];

/// `Sat Dec 26 15:39:56 2026 `: true where a line starts with a time
/// in that form.
fn timed(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() > 25
        && bytes[3] == b' '
        && bytes[7] == b' '
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b' '
        && bytes[24] == b' '
        && bytes[20..24].iter().all(u8::is_ascii_digit)
}

fn unquoted(text: &str) -> &str {
    text.strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(text)
}

/// `[pid 4001] [ada] OK DOWNLOAD: Client "192.0.2.7", "/a.txt", 26
/// bytes, 60.03Kbyte/sec`
fn vsftpd(rest: &str, entry: &mut Entry) -> bool {
    let Some((pid, mut rest)) = rest.strip_prefix("[pid ").and_then(|r| r.split_once("] ")) else {
        return false;
    };
    put(entry, "pid", pid.parse::<i64>().ok());
    if let Some((user, after)) = rest.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        put(entry, "user", user);
        rest = after;
    }
    let Some((what, after)) = rest.split_once(": Client \"") else {
        put(entry, "message", rest);
        return true;
    };
    let conversation = what == "FTP command" || what == "FTP response";
    match what.split_once(' ') {
        Some((status @ ("OK" | "FAIL"), action)) => {
            put(entry, "status", status);
            put(entry, "action", action);
        }
        _ => put(entry, "action", what),
    }
    let (client, after) = after.split_once('"').unwrap_or((after, ""));
    put(entry, "client", client);
    let more = after.strip_prefix(", ").unwrap_or(after);
    if more.is_empty() {
        return true;
    }
    put(entry, "message", more);
    if conversation {
        let key = if what == "FTP command" {
            "command"
        } else {
            "response"
        };
        put(entry, key, unquoted(more));
    } else if let Some(at) = more.rfind(" bytes, ") {
        put(entry, "rate", &more[at + 8..]);
        if let Some((target, bytes)) = more[..at].rsplit_once(", ") {
            put(entry, "target", unquoted(target));
            put(entry, "bytes", bytes.parse::<u64>().ok());
        }
    } else if more.starts_with('"') && more.ends_with('"') && more.len() > 1 {
        put(entry, "target", unquoted(more));
    }
    true
}

/// The shared form, after its time: `1 192.0.2.7 26 /a.txt b _ o a
/// ada@example.org ftp 0 * c`. The file's name can have spaces in it,
/// so the words are counted from both ends.
fn xferlog(rest: &str, entry: &mut Entry) -> bool {
    let words: Vec<&str> = rest.split(' ').filter(|w| !w.is_empty()).collect();
    if words.len() < 13 {
        return false;
    }
    let tail = &words[words.len() - 9..];
    let action = match tail[2] {
        "o" => "DOWNLOAD",
        "i" => "UPLOAD",
        "d" => "DELETE",
        _ => return false,
    };
    let Ok(seconds) = words[0].parse::<u64>() else {
        return false;
    };
    put(entry, "duration_seconds", seconds);
    put(entry, "client", words[1]);
    put(entry, "bytes", words[2].parse::<u64>().ok());
    put(entry, "target", words[3..words.len() - 9].join(" "));
    put(entry, "action", action);
    put(
        entry,
        "transfer_type",
        match tail[0] {
            "a" => "ascii",
            "b" => "binary",
            other => other,
        },
    );
    put(
        entry,
        "access",
        match tail[3] {
            "a" => "anonymous",
            "g" => "guest",
            "r" => "real",
            other => other,
        },
    );
    put(entry, "user", tail[4]);
    put(entry, "service", tail[5]);
    put(
        entry,
        "status",
        match tail[8] {
            "c" => "complete",
            "i" => "incomplete",
            other => other,
        },
    );
    true
}

struct Ftp;

impl Lines for Ftp {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let mut entry = new(number);
        let read = timed(text) && {
            put(&mut entry, "time_written", &text[..24]);
            let rest = &text[25..];
            if rest.starts_with("[pid ") {
                put(&mut entry, "log", "vsftpd");
                vsftpd(rest, &mut entry)
            } else {
                put(&mut entry, "log", "xferlog");
                xferlog(rest, &mut entry)
            }
        };
        if !read {
            put(&mut entry, "message", text);
            put(&mut entry, "error", NO_FORM);
        }
        out.push(entry);
    }

    fn end(&mut self, _out: &mut Vec<Entry>) {}
}

pub struct FtpServerLogs;

impl Parser for FtpServerLogs {
    fn artifact_id(&self) -> &'static str {
        "ftp_server_logs"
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

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let (mut records, mut unread) = (0u64, 0u64);
        for source in sources {
            let new = |number: u64| {
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "line", number);
                entry
            };
            let (read, failed) = read_log(source, &mut Ftp, &new, sink)?;
            records += read;
            unread += failed;
        }
        Ok(json!({"records": records, "not_read": unread}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        FtpServerLogs.parse(&[source]).unwrap()
    }

    #[test]
    fn vsftpds_log_of_a_visit() {
        let entries = read(
            "/var/log/vsftpd.log",
            "Wed Mar  4 09:10:11 2026 [pid 4001] CONNECT: Client \"192.0.2.7\"\n\
             Wed Mar  4 09:10:11 2026 [pid 4001] FTP command: Client \"192.0.2.7\", \"USER ada\"\n\
             Wed Mar  4 09:10:11 2026 [pid 4001] [ada] FTP response: Client \"192.0.2.7\", \"257 \"/\" is the current directory\"\n\
             Wed Mar  4 09:10:12 2026 [pid 4000] [ada] OK LOGIN: Client \"192.0.2.7\"\n\
             Wed Mar  4 09:10:12 2026 [pid 4000] [ftp] OK LOGIN: Client \"192.0.2.7\", anon password \"ada@example.org\"\n\
             Wed Mar  4 09:10:13 2026 [pid 4002] [ada] OK DOWNLOAD: Client \"192.0.2.7\", \"/reports/q1, final.txt\", 2600 bytes, 60.03Kbyte/sec\n\
             Wed Mar  4 09:10:14 2026 [pid 4002] [ada] OK MKDIR: Client \"192.0.2.7\", \"/drop\"\n\
             Wed Mar  4 09:10:15 2026 [pid 4003] [mallory] FAIL LOGIN: Client \"192.0.2.9\"\n\
             something else\n",
        );
        assert_eq!(entries.len(), 9);
        let connect = &entries[0];
        assert_eq!(connect["log"], "vsftpd");
        assert_eq!(connect["time_written"], "Wed Mar  4 09:10:11 2026");
        assert_eq!(connect["pid"], 4001);
        assert_eq!(connect["action"], "CONNECT");
        assert_eq!(connect["client"], "192.0.2.7");
        assert_eq!(connect["user"], Value::Null);
        assert_eq!(entries[1]["action"], "FTP command");
        assert_eq!(entries[1]["command"], "USER ada");
        assert_eq!(entries[2]["user"], "ada");
        assert_eq!(entries[2]["response"], "257 \"/\" is the current directory");
        assert_eq!(entries[3]["status"], "OK");
        assert_eq!(entries[3]["action"], "LOGIN");
        assert_eq!(entries[4]["message"], "anon password \"ada@example.org\"");
        let download = &entries[5];
        assert_eq!(download["action"], "DOWNLOAD");
        assert_eq!(download["target"], "/reports/q1, final.txt");
        assert_eq!(download["bytes"], 2600);
        assert_eq!(download["rate"], "60.03Kbyte/sec");
        assert_eq!(entries[6]["action"], "MKDIR");
        assert_eq!(entries[6]["target"], "/drop");
        assert_eq!(entries[7]["status"], "FAIL");
        assert_eq!(entries[7]["user"], "mallory");
        assert_eq!(entries[7]["client"], "192.0.2.9");
        assert_eq!(entries[8]["error"], NO_FORM);
        assert!(entries[..8].iter().all(|e| e["error"].is_null()));
    }

    #[test]
    fn the_shared_transfer_log() {
        let entries = read(
            "/var/log/xferlog",
            "Wed Mar  4 09:10:11 2026 1 192.0.2.7 26 /pub/a file.txt b _ o a ada@example.org ftp 0 * c\n\
             Wed Mar  4 09:10:12 2026 14 192.0.2.9 9000 /home/grace/in.bin a _ i r grace ftp 0 * i\n",
        );
        assert_eq!(entries.len(), 2);
        let down = &entries[0];
        assert_eq!(down["log"], "xferlog");
        assert_eq!(down["time_written"], "Wed Mar  4 09:10:11 2026");
        assert_eq!(down["duration_seconds"], 1);
        assert_eq!(down["client"], "192.0.2.7");
        assert_eq!(down["bytes"], 26);
        assert_eq!(down["target"], "/pub/a file.txt");
        assert_eq!(down["action"], "DOWNLOAD");
        assert_eq!(down["transfer_type"], "binary");
        assert_eq!(down["access"], "anonymous");
        assert_eq!(down["user"], "ada@example.org");
        assert_eq!(down["service"], "ftp");
        assert_eq!(down["status"], "complete");
        let up = &entries[1];
        assert_eq!(up["action"], "UPLOAD");
        assert_eq!(up["transfer_type"], "ascii");
        assert_eq!(up["access"], "real");
        assert_eq!(up["user"], "grace");
        assert_eq!(up["status"], "incomplete");
    }
}
