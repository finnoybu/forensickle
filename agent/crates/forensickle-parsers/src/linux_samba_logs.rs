//! `samba_logs`: the logs of a Linux machine that shares files the
//! Windows way. Samba keeps one for each of its services and, as
//! commonly set, one for each machine that connects: who tried to sign
//! in, from where and with what result, and (where the log level is
//! raised) each file opened.
//!
//! A record is a header line, `[time, level] file:line(function)`, and
//! the indented lines under it. Where Samba is set to audit sign-ins it
//! also writes each as a JSON object, which is read into the same
//! columns.
//!
//! One entry for each record:
//!   line            the line the record starts on, from 1
//!   log             what the file's name says after `log.`: a service
//!                   of Samba's (`smbd`, `nmbd`...) or the name or
//!                   address of a machine that connected
//!   timestamp       UTC epoch ms, for a record with a JSON object,
//!                   which carries its zone
//!   time_written    the header's time as written: local time, no zone
//!   level           the debug level the record was written at
//!   pid             the process, where Samba is set to write it
//!   component, function
//!                   the source file and line, and the function
//!   type            of a JSON object: `Authentication`,
//!                   `Authorization`...
//!   action          `authentication`, `opened file`, `closed file`
//!   status          the result, as Samba names it
//!                   (`NT_STATUS_NO_SUCH_USER`, `NT_STATUS_OK`)
//!   user, domain, workstation
//!                   who, as the client gave it
//!   client, client_port
//!                   where from
//!   service         what was signed in to (`SMB2`)
//!   target          the file
//!   message         the lines under the header, without the JSON
//!   details         the JSON object, whole
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::ai_tools::written_time;
use crate::log_lines::{add_line, between, flush, host_port, put, read_log, Entry, Lines};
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
    "log",
    "timestamp",
    "time_written",
    "level",
    "pid",
    "component",
    "function",
    "type",
    "action",
    "status",
    "user",
    "domain",
    "workstation",
    "client",
    "client_port",
    "service",
    "target",
    "message",
    "details",
    "error",
];

/// `log.smbd` and `log.192.0.2.7.old` give `smbd` and `192.0.2.7`.
fn log_of(name: &str) -> &str {
    let name = name.strip_prefix("log.").unwrap_or(name);
    let name = name.strip_suffix(".gz").unwrap_or(name);
    let name = name.strip_suffix(".old").unwrap_or(name);
    match name.rsplit_once('.') {
        Some((stem, number))
            if !number.is_empty()
                && number.len() <= 2
                && number.bytes().all(|b| b.is_ascii_digit())
                && !stem.bytes().all(|b| b.is_ascii_digit() || b == b'.') =>
        {
            stem
        }
        _ => name,
    }
}

/// `ipv4:192.0.2.7:41014` into the address and the port.
fn address(text: &str, entry: &mut Entry) {
    let text = text
        .strip_prefix("ipv4:")
        .or_else(|| text.strip_prefix("ipv6:"))
        .unwrap_or(text);
    let (host, port) = host_port(text);
    put(entry, "client", host);
    put(entry, "client_port", port);
}

/// A header line into a new entry: `[2026/12/26 15:40:19.886954,  2,
/// pid=4001] source3/auth/auth.c:353(auth_check_ntlm_password)`.
fn header(text: &str, entry: &mut Entry) -> bool {
    let bytes = text.as_bytes();
    let shaped = bytes.len() > 20 && bytes[0] == b'[' && bytes[5] == b'/' && bytes[8] == b'/';
    if !shaped {
        return false;
    }
    let Some((inner, after)) = text[1..].split_once(']') else {
        return false;
    };
    let mut parts = inner.split(',').map(str::trim);
    put(entry, "time_written", parts.next().unwrap_or(""));
    put(
        entry,
        "level",
        parts.next().and_then(|level| level.parse::<i64>().ok()),
    );
    for part in parts {
        if let Some(pid) = part.strip_prefix("pid=") {
            put(entry, "pid", pid.parse::<i64>().ok());
        }
    }
    let place = after.trim();
    match place.split_once('(') {
        Some((file, function)) => {
            put(entry, "component", file);
            put(entry, "function", function.trim_end_matches(')'));
        }
        None if !place.is_empty() => put(entry, "component", place),
        None => {}
    }
    true
}

/// A sign-in as Samba's audit writes it, into the entry's columns.
fn audit(object: &Value, entry: &mut Entry) {
    let kind = object.get("type").and_then(Value::as_str);
    put(entry, "type", kind);
    if let Some(time) = object.get("timestamp").and_then(Value::as_str) {
        put(entry, "timestamp", written_time(time));
    }
    if let Some(inner) = kind.and_then(|kind| object.get(kind)) {
        let text = |key: &str| inner.get(key).and_then(Value::as_str);
        if let Some(status) = text("status") {
            put(entry, "status", status);
        }
        if let Some(remote) = text("remoteAddress") {
            address(remote, entry);
        }
        for (key, column) in [
            ("clientAccount", "user"),
            ("account", "user"),
            ("clientDomain", "domain"),
            ("domain", "domain"),
            ("workstation", "workstation"),
            ("serviceDescription", "service"),
        ] {
            if let Some(value) = text(key) {
                put(entry, column, value);
            }
        }
    }
    put(entry, "details", object.clone());
}

/// What the lines under a header say, where they are in a form seen.
fn read_message(entry: &mut Entry) {
    let Some(message) = entry
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return;
    };
    if let Some(rest) = message.strip_prefix("Auth: [") {
        // `Auth: [SMB2,(null)] user [DOMAIN]\[ada] at [...] with
        // [NTLMv2] status [NT_STATUS_OK] workstation [PC7] remote host
        // [ipv4:192.0.2.7:41014] ...`
        put(entry, "action", "authentication");
        put(
            entry,
            "service",
            rest.split([',', ']']).next().unwrap_or(""),
        );
        if let Some(domain) = between(&message, " user [", "]") {
            put(entry, "domain", domain);
        }
        if let Some(user) = between(&message, "]\\[", "]") {
            put(entry, "user", user);
        }
        for (mark, column) in [(" status [", "status"), (" workstation [", "workstation")] {
            if let Some(value) = between(&message, mark, "]") {
                put(entry, column, value);
            }
        }
        if let Some(remote) = between(&message, " remote host [", "]") {
            address(remote, entry);
        }
    } else if message.contains("Authentication for user [") {
        // `check_ntlm_password:  Authentication for user [ada] ->
        // [ada] FAILED with error NT_STATUS_WRONG_PASSWORD, ...`
        put(entry, "action", "authentication");
        if let Some(user) = between(&message, "for user [", "]") {
            put(entry, "user", user);
        }
        if let Some((_, rest)) = message.split_once(" with error ") {
            put(entry, "status", rest.split([',', ' ']).next().unwrap_or(""));
        } else if message.contains(" succeeded") {
            put(entry, "status", "NT_STATUS_OK");
        }
    } else {
        // `ada opened file a.txt read=Yes write=No (numopen=2)`
        // `ada closed file a.txt (numopen=0) NT_STATUS_OK`
        for (action, mark, close) in [
            ("opened file", " opened file ", " read="),
            ("closed file", " closed file ", " (numopen="),
        ] {
            let Some((user, rest)) = message.split_once(mark) else {
                continue;
            };
            if user.contains(' ') {
                continue;
            }
            put(entry, "action", action);
            put(entry, "user", user);
            put(entry, "target", rest.split(close).next().unwrap_or(rest));
            if let Some(status) = rest
                .rsplit(' ')
                .next()
                .filter(|s| s.starts_with("NT_STATUS_"))
            {
                put(entry, "status", status);
            }
        }
    }
}

#[derive(Default)]
struct Samba {
    pending: Option<Entry>,
}

impl Samba {
    fn done(&mut self, out: &mut Vec<Entry>) {
        if let Some(entry) = self.pending.as_mut() {
            read_message(entry);
        }
        flush(&mut self.pending, out);
    }
}

impl Lines for Samba {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let mut entry = new(number);
        if header(text, &mut entry) {
            self.done(out);
            self.pending = Some(entry);
            return;
        }
        // Samba's smaller services start their logs with lines that have
        // no header over them: those are a record with no time.
        let held = self.pending.get_or_insert(entry);
        let body = text.trim();
        if body.starts_with('{') && body.ends_with('}') {
            if let Ok(object) = serde_json::from_str::<Value>(body) {
                audit(&object, held);
                return;
            }
        }
        add_line(held, "message", text.strip_prefix("  ").unwrap_or(text));
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        self.done(out);
    }
}

pub struct SambaLogs;

impl Parser for SambaLogs {
    fn artifact_id(&self) -> &'static str {
        "samba_logs"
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
            let log = log_of(file_name(&source.original_path));
            let new = |number: u64| {
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "line", number);
                put(&mut entry, "log", log);
                entry
            };
            let (read, failed) = read_log(source, &mut Samba::default(), &new, sink)?;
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
        SambaLogs.parse(&[source]).unwrap()
    }

    #[test]
    fn the_log_is_named_for_a_service_or_a_machine() {
        assert_eq!(log_of("log.smbd"), "smbd");
        assert_eq!(log_of("log.smbd.old"), "smbd");
        assert_eq!(log_of("log.smbd.1.gz"), "smbd");
        assert_eq!(log_of("log.192.0.2.7"), "192.0.2.7");
        assert_eq!(log_of("log.192.0.2.7.old"), "192.0.2.7");
        assert_eq!(log_of("log.pc7"), "pc7");
        assert_eq!(log_of("log."), "");
    }

    #[test]
    fn a_service_starting_and_files_opened() {
        let entries = read(
            "/var/log/samba/log.pc7",
            "  added interface lo ip=::1 bcast= netmask=ffff::\n  \
             added interface lo ip=127.0.0.1 bcast=127.255.255.255 netmask=255.0.0.0\n\
             [2026/03/04 09:10:11.384377,  0] source3/smbd/server.c:2119(main)\n  \
             smbd version 4.23.6 started.\n  \
             Copyright Andrew Tridgell and the Samba Team 1992-2025\n\
             [2026/03/04 09:10:12.535042,  2, pid=4001, effective(0, 0), real(0, 0)] source3/smbd/open.c:1291(open_file)\n  \
             ada opened file reports/q1 final.txt read=Yes write=No (numopen=2)\n\
             [2026/03/04 09:10:12.535716,  2] source3/smbd/close.c:963(close_normal_file)\n  \
             ada closed file reports/q1 final.txt (numopen=0) NT_STATUS_OK\n",
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["error"], Value::Null);
        assert_eq!(entries[0]["line"], 1);
        assert_eq!(entries[0]["time_written"], Value::Null);
        assert_eq!(
            entries[0]["message"],
            "added interface lo ip=::1 bcast= netmask=ffff::\nadded interface lo ip=127.0.0.1 bcast=127.255.255.255 netmask=255.0.0.0"
        );
        let start = &entries[1];
        assert_eq!(start["log"], "pc7");
        assert_eq!(start["line"], 3);
        assert_eq!(start["time_written"], "2026/03/04 09:10:11.384377");
        assert_eq!(start["timestamp"], Value::Null);
        assert_eq!(start["level"], 0);
        assert_eq!(start["component"], "source3/smbd/server.c:2119");
        assert_eq!(start["function"], "main");
        assert_eq!(
            start["message"],
            "smbd version 4.23.6 started.\nCopyright Andrew Tridgell and the Samba Team 1992-2025"
        );
        let opened = &entries[2];
        assert_eq!(opened["pid"], 4001);
        assert_eq!(opened["level"], 2);
        assert_eq!(opened["action"], "opened file");
        assert_eq!(opened["user"], "ada");
        assert_eq!(opened["target"], "reports/q1 final.txt");
        assert_eq!(opened["status"], Value::Null);
        let closed = &entries[3];
        assert_eq!(closed["action"], "closed file");
        assert_eq!(closed["target"], "reports/q1 final.txt");
        assert_eq!(closed["status"], "NT_STATUS_OK");
    }

    #[test]
    fn sign_ins_in_words_and_as_the_audit_writes_them() {
        let entries = read(
            "/var/log/samba/log.192.0.2.7",
            concat!(
                "[2026/03/04 09:10:11.886954,  2] source3/auth/auth.c:353(auth_check_ntlm_password)\n",
                "  check_ntlm_password:  Authentication for user [ada] -> [ada] FAILED with error NT_STATUS_WRONG_PASSWORD, authoritative=1\n",
                "[2026/03/04 09:10:11.887035,  2] auth/auth_log.c:860(log_authentication_event_human_readable)\n",
                "  Auth: [SMB2,(null)] user [OFFICE]\\[ada] at [Wed, 04 Mar 2026 09:10:11.887019 EST] with [NTLMv2] status [NT_STATUS_WRONG_PASSWORD] workstation [PC7] remote host [ipv4:192.0.2.7:41014] mapped to [OFFICE]\\[ada]. local host [ipv4:192.0.2.1:445] \n",
                "  {\"timestamp\": \"2026-03-04T09:10:11.887101-0500\", \"type\": \"Authentication\", \"Authentication\": {\"version\": {\"major\": 1, \"minor\": 3}, \"eventId\": 4625, \"status\": \"NT_STATUS_WRONG_PASSWORD\", \"localAddress\": \"ipv4:192.0.2.1:445\", \"remoteAddress\": \"ipv4:192.0.2.7:41014\", \"serviceDescription\": \"SMB2\", \"clientDomain\": \"OFFICE\", \"clientAccount\": \"ada\", \"workstation\": \"PC7\"}}\n",
            ),
        );
        assert_eq!(entries.len(), 2);
        let checked = &entries[0];
        assert_eq!(checked["log"], "192.0.2.7");
        assert_eq!(checked["action"], "authentication");
        assert_eq!(checked["user"], "ada");
        assert_eq!(checked["status"], "NT_STATUS_WRONG_PASSWORD");
        let audited = &entries[1];
        assert_eq!(audited["line"], 3);
        assert_eq!(audited["type"], "Authentication");
        assert_eq!(audited["timestamp"], json!(1_772_633_411_887i64));
        assert_eq!(audited["action"], "authentication");
        assert_eq!(audited["service"], "SMB2");
        assert_eq!(audited["domain"], "OFFICE");
        assert_eq!(audited["user"], "ada");
        assert_eq!(audited["workstation"], "PC7");
        assert_eq!(audited["status"], "NT_STATUS_WRONG_PASSWORD");
        assert_eq!(audited["client"], "192.0.2.7");
        assert_eq!(audited["client_port"], 41014);
        assert_eq!(audited["details"]["Authentication"]["eventId"], 4625);
        // The object is in `details`, not in the message twice.
        assert!(!audited["message"].as_str().unwrap().contains("eventId"));
        assert!(audited["message"]
            .as_str()
            .unwrap()
            .starts_with("Auth: [SMB2"));
    }
}
