//! `mail_server_logs`: the logs Exim and Dovecot keep themselves. Exim's
//! main log has a line for each message it took in and each delivery,
//! and for what it refused; Dovecot's has each sign-in to a mailbox,
//! let in or refused, with the address it came from.
//!
//! What a mail server sends to syslog instead (Postfix does, and
//! Dovecot unless it is given a log of its own) is in `syslog`.
//!
//! One entry for each record:
//!   line            the line the record starts on, from 1
//!   server          `exim` or `dovecot`, from the file's path
//!   log             for Exim `main`, `reject` or `panic`, from the
//!                   file's name; `server` for Dovecot
//!   timestamp       UTC epoch ms, where Exim is set to write its zone
//!   time_written    the time as written: local time, and for Dovecot
//!                   without the year
//!   pid             the process, where the line gives it
//!   level, component
//!                   Dovecot's (`Info`, `imap-login`)
//!   message_id      Exim's own name for a message, the same on every
//!                   line about it
//!   event           what an Exim line records: `received`,
//!                   `delivered`, `failed`, `deferred`, `completed`,
//!                   `rejected`
//!   sender, recipient
//!   user            who signed in, or tried to; for a message handed
//!                   to Exim on the machine, the account that did
//!   client          the address the other side connected from
//!   message         the line after its time and message name
//!   details         what else the line gives. For Exim under its own
//!                   letters: `H` host, `P` protocol, `S` size, `R`
//!                   router, `T` transport, `A` how it signed in, `X`
//!                   the encryption, `id` the message's own id
//!   error           what could not be read

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::ai_tools::written_time;
use crate::log_lines::{
    add_line, between, dated, detail, flush, put, read_log, Entry, Lines, NO_FORM,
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
    "pid",
    "level",
    "component",
    "message_id",
    "event",
    "sender",
    "recipient",
    "user",
    "client",
    "message",
    "details",
    "error",
];

fn server_of(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("dovecot") {
        Some("dovecot")
    } else if lower.contains("exim") {
        Some("exim")
    } else {
        None
    }
}

/// True for the name Exim gives a message: `1a2b3c-000456-7D`, or since
/// 4.97 `1xhYXf-00000000UGw-1sxK`.
fn exim_id(word: &str) -> bool {
    let parts: Vec<&str> = word.split('-').collect();
    let lengths: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    (lengths == [6, 6, 2] || lengths == [6, 11, 4])
        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// The address in the first `[...]` that holds one.
fn bracketed_address(text: &str) -> Option<&str> {
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let close = after.find(']')?;
        let inner = &after[..close];
        let shaped = inner.contains(['.', ':'])
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':'));
        if shaped {
            return Some(inner);
        }
        rest = &after[close + 1..];
    }
    None
}

fn angled(word: &str) -> &str {
    word.strip_prefix('<')
        .and_then(|w| w.strip_suffix('>'))
        .unwrap_or(word)
}

/// The words of an Exim line after its address, which are `K=value`
/// until the text of an error starts.
fn exim_fields(words: &[&str], entry: &mut Entry) {
    let mut at = 0;
    while at < words.len() {
        let word = words[at];
        at += 1;
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        let lettered =
            !key.is_empty() && key.len() <= 4 && key.chars().all(|c| c.is_ascii_alphabetic());
        if !lettered && key != "id" {
            continue;
        }
        let mut value = value.to_string();
        // A host is its name, then what it called itself in brackets
        // and its address in square ones.
        while key == "H" && at < words.len() && words[at].starts_with(['(', '[']) {
            value.push(' ');
            value.push_str(words[at]);
            at += 1;
        }
        // A value in quotes can have spaces in it.
        while value.starts_with('"')
            && !(value.len() > 1 && value.ends_with('"'))
            && at < words.len()
        {
            value.push(' ');
            value.push_str(words[at]);
            at += 1;
        }
        match key {
            "H" => {
                if let Some(address) = bracketed_address(&value) {
                    put(entry, "client", address);
                }
            }
            "U" => put(entry, "user", value.as_str()),
            "A" => {
                if let Some((_, user)) = value.split_once(':') {
                    put(entry, "user", user);
                }
            }
            "F" => put(entry, "sender", angled(&value)),
            _ => {}
        }
        detail(entry, key, value.trim_matches('"'));
    }
}

fn exim_record(text: &str, entry: &mut Entry) {
    // `2026-12-26 15:39:03`, then the zone where Exim is set to write
    // it, then the process in brackets where it is set to.
    let end = text[19..].find(' ').map_or(text.len(), |at| at + 19);
    let mut time = &text[..end];
    let mut rest = text[end..].trim_start();
    let zone = rest.split(' ').next().unwrap_or("");
    let zoned = zone.len() == 5
        && zone.starts_with(['+', '-'])
        && zone[1..].bytes().all(|b| b.is_ascii_digit());
    if zoned {
        put(
            entry,
            "timestamp",
            written_time(&format!("{}{zone}", time.replace(' ', "T"))),
        );
        time = &text[..end + 1 + zone.len()];
        rest = rest[zone.len()..].trim_start();
    }
    put(entry, "time_written", time);
    if let Some((pid, after)) = rest.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        if let Ok(pid) = pid.parse::<i64>() {
            put(entry, "pid", pid);
            rest = after;
        }
    }
    let (first, after) = rest.split_once(' ').unwrap_or((rest, ""));
    if !exim_id(first) {
        put(entry, "message", rest);
        if rest.contains(" rejected ") {
            put(entry, "event", "rejected");
        }
        if let Some(address) = bracketed_address(rest) {
            put(entry, "client", address);
        }
        if let Some(sender) = between(rest, " F=<", ">") {
            put(entry, "sender", sender);
        }
        if let Some(recipient) = between(rest, "rejected RCPT <", ">") {
            put(entry, "recipient", recipient);
        }
        return;
    }
    put(entry, "message_id", first);
    put(entry, "message", after);
    let words: Vec<&str> = after.split(' ').filter(|w| !w.is_empty()).collect();
    let event = match words.first().copied() {
        Some("<=") => "received",
        Some("=>" | "->" | ">>") => "delivered",
        Some("**") => "failed",
        Some("==") => "deferred",
        Some("Completed") => "completed",
        _ => return,
    };
    put(entry, "event", event);
    let Some(address) = words.get(1).copied() else {
        return;
    };
    let mut from = 2;
    if event == "received" {
        put(entry, "sender", angled(address));
    } else {
        // `ada <ada@example.org>`: where it went, then the address it
        // was sent to.
        match words.get(2).copied() {
            Some(original) if original.starts_with('<') && original.ends_with('>') => {
                put(entry, "recipient", angled(original));
                detail(entry, "delivered_to", address);
                from = 3;
            }
            _ => put(entry, "recipient", address.trim_end_matches(':')),
        }
    }
    exim_fields(&words[from.min(words.len())..], entry);
}

#[derive(Default)]
struct Exim {
    log: Option<&'static str>,
    pending: Option<Entry>,
}

impl Lines for Exim {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        if dated(text) {
            flush(&mut self.pending, out);
            let mut entry = new(number);
            put(&mut entry, "log", self.log);
            exim_record(text, &mut entry);
            self.pending = Some(entry);
        } else if let Some(entry) = self.pending.as_mut() {
            // More of the line before: advice after a warning, or in
            // the reject log the headers of the message refused.
            add_line(entry, "message", text.trim_start());
        } else {
            let mut entry = new(number);
            put(&mut entry, "log", self.log);
            put(&mut entry, "message", text);
            put(&mut entry, "error", NO_FORM);
            out.push(entry);
        }
    }

    fn end(&mut self, out: &mut Vec<Entry>) {
        flush(&mut self.pending, out);
    }
}

const DOVECOT_LEVELS: &[&str] = &["Info", "Warning", "Error", "Fatal", "Panic", "Debug"];

struct Dovecot;

/// `Dec 26 15:39:31` (15 long) or, where Dovecot is set to write the
/// year, `2026-12-26 15:39:31`: how long the time a line starts with is.
fn dovecot_time(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if dated(text) {
        return Some(19);
    }
    let shaped = bytes.len() > 15
        && bytes[3] == b' '
        && bytes[6] == b' '
        && bytes[9] == b':'
        && bytes[12] == b':'
        && bytes[15] == b' '
        && bytes[..3].iter().all(u8::is_ascii_alphabetic);
    shaped.then_some(15)
}

impl Lines for Dovecot {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>) {
        let mut entry = new(number);
        put(&mut entry, "log", "server");
        let Some(length) = dovecot_time(text) else {
            put(&mut entry, "message", text);
            put(&mut entry, "error", NO_FORM);
            out.push(entry);
            return;
        };
        put(&mut entry, "time_written", &text[..length]);
        let rest = text[length..].trim_start();
        let found = DOVECOT_LEVELS
            .iter()
            .filter_map(|level| {
                let mark = format!(": {level}: ");
                rest.find(&mark).map(|at| (at, *level, mark.len()))
            })
            .min();
        let Some((at, level, mark)) = found else {
            put(&mut entry, "message", rest);
            out.push(entry);
            return;
        };
        put(&mut entry, "level", level);
        // `auth-worker(ada,192.0.2.7)<4001><session>: request [1]`
        let process = &rest[..at];
        let name_end = process.find(['(', '<', ':']).unwrap_or(process.len());
        put(&mut entry, "component", &process[..name_end]);
        if let Some(inner) = between(process, "(", ")") {
            let (user, address) = inner.split_once(',').unwrap_or((inner, ""));
            if !user.is_empty() {
                put(&mut entry, "user", user);
            }
            if !address.is_empty() {
                put(&mut entry, "client", address);
            }
        }
        let mut angles = process
            .split('<')
            .skip(1)
            .filter_map(|part| part.split('>').next());
        if let Some(pid) = angles.next() {
            match pid.parse::<i64>() {
                Ok(pid) => put(&mut entry, "pid", pid),
                Err(_) => detail(&mut entry, "session", pid),
            }
        }
        if let Some(session) = angles.next() {
            detail(&mut entry, "session", session);
        }
        let message = &rest[at + mark..];
        put(&mut entry, "message", message);
        // `user=<ada>, method=PLAIN, rip=192.0.2.7, lip=192.0.2.1`
        for part in message.split(", ") {
            let word = part.rsplit(' ').next().unwrap_or(part);
            let Some((key, value)) = word.split_once('=') else {
                continue;
            };
            let value = angled(value.trim_end_matches(','));
            match key {
                "user" if !value.is_empty() => put(&mut entry, "user", value),
                "rip" => put(&mut entry, "client", value),
                "mpid" => put(&mut entry, "pid", value.parse::<i64>().ok()),
                "lip" | "method" | "session" => detail(&mut entry, key, value),
                _ => {}
            }
        }
        out.push(entry);
    }

    fn end(&mut self, _out: &mut Vec<Entry>) {}
}

pub struct MailServerLogs;

impl Parser for MailServerLogs {
    fn artifact_id(&self) -> &'static str {
        "mail_server_logs"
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
            let Some(server) = server_of(&source.original_path) else {
                continue;
            };
            let new = |number: u64| {
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "line", number);
                put(&mut entry, "server", server);
                entry
            };
            let name = file_name(&source.original_path).to_ascii_lowercase();
            let mut reader: Box<dyn Lines> = if server == "exim" {
                let log = ["main", "reject", "panic"]
                    .into_iter()
                    .find(|kind| name.contains(kind));
                Box::new(Exim { log, pending: None })
            } else {
                Box::new(Dovecot)
            };
            let (read, failed) = read_log(source, reader.as_mut(), &new, sink)?;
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
        MailServerLogs.parse(&[source]).unwrap()
    }

    #[test]
    fn exims_main_log_follows_a_message_in_and_out() {
        let entries = read(
            "/var/log/exim4/mainlog",
            "2026-03-04 09:10:11 Warning: No server certificate defined; will use a selfsigned one.\n \
             Suggested action: either install a certificate or change tls_advertise_hosts option\n\
             2026-03-04 09:10:12 exim 4.99.1 daemon started: pid=4001, -q30m, listening for SMTP on [127.0.0.1]:25\n\
             2026-03-04 09:10:13 1xhYXf-00000000UGw-1sxK <= ada@example.org H=mail.example.org (helo.example.org) [192.0.2.7]:4022 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 A=plain_server:ada S=356 id=abc@example.org T=\"Hello there\"\n\
             2026-03-04 09:10:13 1xhYXf-00000000UGw-1sxK => grace <grace@example.net> R=local_user T=mail_spool\n\
             2026-03-04 09:10:13 1xhYXf-00000000UGw-1sxK Completed\n\
             2026-03-04 09:10:14 1xhYXf-00000000UGz-1zTj <= root@host.example U=root P=local S=370\n\
             2026-03-04 09:10:14 1xhYXf-00000000UGz-1zTj ** nobody@example.net: Unrouteable address\n\
             2026-03-04 09:10:15 1xhYXf-00000000UH8-2EMs <= <> R=1xhYXf-00000000UGz-1zTj U=Debian-exim P=local S=1682\n\
             2026-03-04 09:10:16 H=(helo.example.org) [192.0.2.9] F=<mallory@example.org> rejected RCPT <someone@elsewhere.example>: relay not permitted\n\
             2026-03-04 09:10:17 1a2b3c-000456-7D == heidi@example.net R=dnslookup T=remote_smtp defer (-53): retry time not reached\n",
        );
        assert_eq!(entries.len(), 10);
        assert_eq!(entries[0]["server"], "exim");
        assert_eq!(entries[0]["log"], "main");
        assert_eq!(entries[0]["time_written"], "2026-03-04 09:10:11");
        assert_eq!(entries[0]["timestamp"], Value::Null);
        assert!(entries[0]["message"]
            .as_str()
            .unwrap()
            .contains("one.\nSuggested action"));
        assert_eq!(entries[1]["line"], 3);
        assert_eq!(entries[1]["message_id"], Value::Null);
        let received = &entries[2];
        assert_eq!(received["message_id"], "1xhYXf-00000000UGw-1sxK");
        assert_eq!(received["event"], "received");
        assert_eq!(received["sender"], "ada@example.org");
        assert_eq!(received["client"], "192.0.2.7");
        assert_eq!(received["user"], "ada");
        assert_eq!(
            received["details"]["H"],
            "mail.example.org (helo.example.org) [192.0.2.7]:4022"
        );
        assert_eq!(received["details"]["P"], "esmtpsa");
        assert_eq!(received["details"]["S"], "356");
        assert_eq!(received["details"]["id"], "abc@example.org");
        assert_eq!(received["details"]["T"], "Hello there");
        let delivered = &entries[3];
        assert_eq!(delivered["event"], "delivered");
        assert_eq!(delivered["recipient"], "grace@example.net");
        assert_eq!(delivered["details"]["delivered_to"], "grace");
        assert_eq!(delivered["details"]["R"], "local_user");
        assert_eq!(delivered["details"]["T"], "mail_spool");
        assert_eq!(entries[4]["event"], "completed");
        assert_eq!(entries[5]["user"], "root");
        assert_eq!(entries[5]["sender"], "root@host.example");
        assert_eq!(entries[6]["event"], "failed");
        assert_eq!(entries[6]["recipient"], "nobody@example.net");
        // A bounce has no sender, and names the message it is about.
        assert_eq!(entries[7]["sender"], "");
        assert_eq!(entries[7]["details"]["R"], "1xhYXf-00000000UGz-1zTj");
        let rejected = &entries[8];
        assert_eq!(rejected["event"], "rejected");
        assert_eq!(rejected["client"], "192.0.2.9");
        assert_eq!(rejected["sender"], "mallory@example.org");
        assert_eq!(rejected["recipient"], "someone@elsewhere.example");
        assert_eq!(entries[9]["message_id"], "1a2b3c-000456-7D");
        assert_eq!(entries[9]["event"], "deferred");
        assert_eq!(entries[9]["recipient"], "heidi@example.net");
        assert!(entries.iter().all(|e| e["error"].is_null()));
    }

    #[test]
    fn exims_time_is_placed_where_it_writes_its_zone_and_its_process() {
        let entries = read(
            "/var/log/exim4/rejectlog.1",
            "2026-03-04 09:10:11 -0500 [4001] 1xhYXf-00000000UGw-1sxK Completed\n",
        );
        assert_eq!(entries[0]["log"], "reject");
        assert_eq!(entries[0]["timestamp"], json!(1_772_633_411_000i64));
        assert_eq!(entries[0]["time_written"], "2026-03-04 09:10:11 -0500");
        assert_eq!(entries[0]["pid"], 4001);
        assert_eq!(entries[0]["event"], "completed");
    }

    #[test]
    fn dovecots_log_of_sign_ins_refused() {
        let entries = read(
            "/var/log/dovecot.log",
            "Mar 04 09:10:11 master: Info: Dovecot v2.4.2 (0962ed2104) starting up for imap (core dumps disabled)\n\
             Mar 04 09:10:12 auth-worker(ada,192.0.2.7)<4001><XVc6cI9j1NF/AAAB>: request [1]: Info: pam: pam_authenticate() failed: Authentication failure (Password mismatch?)\n\
             Mar 04 09:10:14 imap-login: Info: Login aborted: Logged out (auth failed, 1 attempts in 4 secs) (auth_failed): user=<ada>, method=PLAIN, rip=192.0.2.7, lip=192.0.2.1, secured, session=<XVc6cI9j1NF/AAAB>\n\
             2026-03-04 09:10:15 imap-login: Info: Login: user=<grace>, method=PLAIN, rip=192.0.2.9, lip=192.0.2.1, mpid=4010, TLS, session=<abc>\n\
             not a line\n",
        );
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["server"], "dovecot");
        assert_eq!(entries[0]["component"], "master");
        assert_eq!(entries[0]["level"], "Info");
        assert_eq!(entries[0]["time_written"], "Mar 04 09:10:11");
        assert!(entries[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("Dovecot v2.4.2"));
        let worker = &entries[1];
        assert_eq!(worker["component"], "auth-worker");
        assert_eq!(worker["user"], "ada");
        assert_eq!(worker["client"], "192.0.2.7");
        assert_eq!(worker["pid"], 4001);
        assert_eq!(worker["details"]["session"], "XVc6cI9j1NF/AAAB");
        assert!(worker["message"]
            .as_str()
            .unwrap()
            .starts_with("pam: pam_authenticate() failed"));
        let aborted = &entries[2];
        assert_eq!(aborted["component"], "imap-login");
        assert_eq!(aborted["user"], "ada");
        assert_eq!(aborted["client"], "192.0.2.7");
        assert_eq!(aborted["details"]["lip"], "192.0.2.1");
        assert_eq!(aborted["details"]["method"], "PLAIN");
        assert_eq!(aborted["details"]["session"], "XVc6cI9j1NF/AAAB");
        assert_eq!(entries[3]["time_written"], "2026-03-04 09:10:15");
        assert_eq!(entries[3]["user"], "grace");
        assert_eq!(entries[3]["pid"], 4010);
        assert_eq!(entries[4]["error"], NO_FORM);
    }
}
