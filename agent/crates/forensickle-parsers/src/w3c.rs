//! Logs in the W3C extended format: the web server's, and the firewall's.
//!
//! Both are plain text. Lines beginning with `#` say things about the log,
//! of which one matters: `#Fields:` names the columns of the lines after
//! it, separated by spaces. It can come more than once in a file, when the
//! logging was reconfigured, and each line is read by the list above it.
//! A value that is absent is written `-`.
//!
//! **IIS** (`iis_logs`) writes a line for each request a web site was
//! sent: when, from where, for what, and how it was answered. A web shell
//! is used through such requests, and an attack on a site is a run of
//! them. The times are UTC. The same artifact reads the logs of the HTTP
//! service beneath IIS (`HTTPERR`), which records requests that never
//! reached a site.
//!
//! IIS entry fields:
//!   source, line       the file, and the line's number in it
//!   log                `iis`, or `http errors`
//!   timestamp          UTC epoch ms
//!   site, computer     the site's and the server's names, where logged
//!   server_ip, server_port   where the request arrived
//!   client_ip, client_port   where it came from
//!   forwarded_for      the address a proxy says it came from, where a
//!                      site logs that
//!   method, uri, query the request
//!   username           the account it was made as, if it signed in
//!   http_version, host, user_agent, referer, cookie   as the client sent
//!                      them. IIS writes a space as `+`, and so they are
//!                      left
//!   status, substatus, win32_status   how it was answered
//!   bytes_sent, bytes_received, time_taken_ms
//!   reason, queue      `http errors`: why it failed, and the application
//!                      pool
//!   other              every column with no field of its own, by name
//!   error              what was wrong with a line or a file
//!
//! **The firewall** (`windows_firewall_log`) writes a line for each
//! connection it dropped or allowed, when it has been told to log them,
//! which it is not unless someone turns that on. The times are the
//! machine's local time, and the log does not say which zone: they are
//! reported as written and are not UTC.
//!
//! Firewall entry fields:
//!   source, line       the file, and the line's number in it
//!   time_local         date and time as written, local to the machine
//!   action             ALLOW, DROP, OPEN, CLOSE, INFO-EVENTS-LOST, ...
//!   protocol           TCP, UDP, ICMP, or a number
//!   src_ip, src_port, dst_ip, dst_port
//!   size               the packet's size in bytes
//!   tcp_flags, tcp_syn, tcp_ack, tcp_win   for TCP
//!   icmp_type, icmp_code   for ICMP
//!   info               what an informational line says
//!   direction          SEND or RECEIVE
//!   pid                the process, on versions that log it
//!   other              every column with no field of its own, by name
//!   error              what was wrong with a line or a file

use std::io::{BufRead, BufReader, Read};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::wer::iso_time;
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

/// No line of a log is this long. One that is, is not a log.
const LONGEST_LINE: usize = 1024 * 1024;

/// What is done with a line: its number, the names of its columns, and
/// its values.
type OnRow<'a> = dyn FnMut(u64, &[String], &[&str]) -> Result<(), ParseError> + 'a;

/// Reads a log a line at a time. `row` is given each line's number, the
/// names of the columns in force, and its values; `trouble` a line that
/// could not be read that way, and why. Returns how many lines were rows.
fn read(
    source: &SourceFile,
    row: &mut OnRow<'_>,
    trouble: &mut dyn FnMut(Option<u64>, String) -> Result<(), ParseError>,
) -> Result<u64, ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut file = BufReader::new(source.open().map_err(io)?);
    let mut columns: Vec<String> = Vec::new();
    let (mut number, mut rows, mut unheaded) = (0u64, 0u64, false);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        // A line at a time, and never more of one than a line can be.
        let taken = file
            .by_ref()
            .take(LONGEST_LINE as u64)
            .read_until(b'\n', &mut raw)
            .map_err(io)?;
        if taken == 0 {
            break;
        }
        number += 1;
        if raw.len() >= LONGEST_LINE && !raw.ends_with(b"\n") {
            trouble(
                Some(number),
                "a line longer than a log's can be: reading stopped here".into(),
            )?;
            break;
        }
        if number == 1 && raw.contains(&0) {
            trouble(None, "this is not text, and so not a log".into())?;
            break;
        }
        let text = String::from_utf8_lossy(&raw);
        let line = text
            .trim_end_matches(['\r', '\n'])
            .trim_start_matches('\u{feff}');
        if line.trim().is_empty() {
            continue;
        }
        if let Some(said) = line.strip_prefix('#') {
            if let Some(names) = said.strip_prefix("Fields:") {
                columns = names.split_whitespace().map(str::to_string).collect();
            }
            continue;
        }
        if columns.is_empty() {
            // Said once: every line of such a file is the same.
            if !unheaded {
                trouble(
                    Some(number),
                    "lines come before anything says what their columns are, and are not read"
                        .into(),
                )?;
                unheaded = true;
            }
            continue;
        }
        let values: Vec<&str> = line.split(' ').filter(|v| !v.is_empty()).collect();
        row(number, &columns, &values)?;
        rows += 1;
    }
    Ok(rows)
}

/// A value, or nothing where the log wrote `-`.
fn present(value: &str) -> Option<&str> {
    (value != "-" && !value.is_empty()).then_some(value)
}

fn blank(fields: &[&str], source: &SourceFile, line: Option<u64>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("line".into(), json!(line));
    entry
}

/// How a column is reported: the field it goes in, and whether it is a
/// number.
type Columns = [(&'static str, &'static str, bool)];

/// Puts a line's values into an entry by the names of its columns. What
/// has no field goes under `other`; a count that does not match is said.
fn place(
    entry: &mut Map<String, Value>,
    known: &Columns,
    columns: &[String],
    values: &[&str],
) -> Option<(String, String)> {
    let mut other = Map::new();
    let (mut date, mut time) = (None, None);
    for (name, value) in columns.iter().zip(values) {
        let Some(value) = present(value) else {
            continue;
        };
        if name == "date" {
            date = Some(value.to_string());
            continue;
        }
        if name == "time" {
            time = Some(value.to_string());
            continue;
        }
        match known
            .iter()
            .find(|(column, _, _)| column.eq_ignore_ascii_case(name))
        {
            Some((_, field, true)) => match value.parse::<u64>() {
                Ok(number) => {
                    entry.insert(field.to_string(), json!(number));
                }
                Err(_) => {
                    other.insert(name.clone(), json!(value));
                }
            },
            Some((_, field, false)) => {
                entry.insert(field.to_string(), json!(value));
            }
            None => {
                other.insert(name.clone(), json!(value));
            }
        }
    }
    if columns.len() != values.len() {
        entry.insert(
            "error".into(),
            json!(format!(
                "the line has {} values where its columns are {}",
                values.len(),
                columns.len()
            )),
        );
    }
    if !other.is_empty() {
        entry.insert("other".into(), Value::Object(other));
    }
    date.zip(time)
}

pub struct IisLogs;

const IIS_FIELDS: [&str; 30] = [
    "source",
    "line",
    "log",
    "timestamp",
    "site",
    "computer",
    "server_ip",
    "server_port",
    "client_ip",
    "client_port",
    "forwarded_for",
    "method",
    "uri",
    "query",
    "username",
    "http_version",
    "host",
    "user_agent",
    "referer",
    "cookie",
    "status",
    "substatus",
    "win32_status",
    "bytes_sent",
    "bytes_received",
    "time_taken_ms",
    "reason",
    "queue",
    "other",
    "error",
];

const IIS_COLUMNS: &Columns = &[
    ("s-sitename", "site", false),
    ("s-computername", "computer", false),
    ("s-ip", "server_ip", false),
    ("s-port", "server_port", true),
    ("c-ip", "client_ip", false),
    ("c-port", "client_port", true),
    ("X-Forwarded-For", "forwarded_for", false),
    ("cs(X-Forwarded-For)", "forwarded_for", false),
    ("cs-method", "method", false),
    ("cs-uri-stem", "uri", false),
    ("cs-uri", "uri", false),
    ("cs-uri-query", "query", false),
    ("cs-username", "username", false),
    ("cs-version", "http_version", false),
    ("cs-host", "host", false),
    ("cs(Host)", "host", false),
    ("cs(User-Agent)", "user_agent", false),
    ("cs(Referer)", "referer", false),
    ("cs(Cookie)", "cookie", false),
    ("sc-status", "status", true),
    ("sc-substatus", "substatus", true),
    ("sc-win32-status", "win32_status", true),
    ("sc-bytes", "bytes_sent", true),
    ("cs-bytes", "bytes_received", true),
    ("time-taken", "time_taken_ms", true),
    ("s-reason", "reason", false),
    ("s-queuename", "queue", false),
];

impl Parser for IisLogs {
    fn artifact_id(&self) -> &'static str {
        "iis_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &IIS_FIELDS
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
        let (mut files, mut lines) = (0u64, 0u64);
        for source in sources {
            let lower = source.original_path.to_ascii_lowercase();
            if !lower.ends_with(".log") {
                continue;
            }
            let log = if lower.contains("\\httperr\\") {
                "http errors"
            } else {
                "iis"
            };
            // Both closures write to the sink, one after the other.
            let sink = std::cell::RefCell::new(&mut *sink);
            lines += read(
                source,
                &mut |number, columns, values| {
                    let mut entry = blank(&IIS_FIELDS, source, Some(number));
                    entry.insert("log".into(), json!(log));
                    if let Some((date, time)) = place(&mut entry, IIS_COLUMNS, columns, values) {
                        entry.insert(
                            "timestamp".into(),
                            json!(iso_time(&format!("{date}T{time}"))),
                        );
                    }
                    (sink.borrow_mut())(Value::Object(entry))
                },
                &mut |number, reason| {
                    let mut entry = blank(&IIS_FIELDS, source, number);
                    entry.insert("log".into(), json!(log));
                    entry.insert("error".into(), json!(reason));
                    (sink.borrow_mut())(Value::Object(entry))
                },
            )?;
            files += 1;
        }
        Ok(json!({ "files": files, "lines": lines }))
    }
}

pub struct FirewallLog;

const FIREWALL_FIELDS: [&str; 21] = [
    "source",
    "line",
    "time_local",
    "action",
    "protocol",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "size",
    "tcp_flags",
    "tcp_syn",
    "tcp_ack",
    "tcp_win",
    "icmp_type",
    "icmp_code",
    "info",
    "direction",
    "pid",
    "other",
    "error",
];

const FIREWALL_COLUMNS: &Columns = &[
    ("action", "action", false),
    ("protocol", "protocol", false),
    ("src-ip", "src_ip", false),
    ("src-port", "src_port", true),
    ("dst-ip", "dst_ip", false),
    ("dst-port", "dst_port", true),
    ("size", "size", true),
    ("tcpflags", "tcp_flags", false),
    ("tcpsyn", "tcp_syn", true),
    ("tcpack", "tcp_ack", true),
    ("tcpwin", "tcp_win", true),
    ("icmptype", "icmp_type", true),
    ("icmpcode", "icmp_code", true),
    ("info", "info", false),
    ("path", "direction", false),
    ("pid", "pid", true),
];

impl Parser for FirewallLog {
    fn artifact_id(&self) -> &'static str {
        "windows_firewall_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIREWALL_FIELDS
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
        let (mut files, mut lines) = (0u64, 0u64);
        for source in sources {
            let sink = std::cell::RefCell::new(&mut *sink);
            lines += read(
                source,
                &mut |number, columns, values| {
                    let mut entry = blank(&FIREWALL_FIELDS, source, Some(number));
                    if let Some((date, time)) = place(&mut entry, FIREWALL_COLUMNS, columns, values)
                    {
                        // Written out as it stands: the log names no zone.
                        entry.insert("time_local".into(), json!(format!("{date}T{time}")));
                    }
                    (sink.borrow_mut())(Value::Object(entry))
                },
                &mut |number, reason| {
                    let mut entry = blank(&FIREWALL_FIELDS, source, number);
                    entry.insert("error".into(), json!(reason));
                    (sink.borrow_mut())(Value::Object(entry))
                },
            )?;
            files += 1;
        }
        Ok(json!({ "files": files, "lines": lines }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex240301.log";

    const IIS: &str = "#Software: Microsoft Internet Information Services 10.0\r\n\
#Version: 1.0\r\n\
#Date: 2024-03-01 00:00:00\r\n\
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n\
2024-03-01 00:00:00 10.0.0.5 GET /index.html - 443 - 203.0.113.9 Mozilla/5.0+(Windows+NT+10.0) - 200 0 0 15\r\n\
2024-03-01 00:01:00 10.0.0.5 POST /uploads/shell.aspx cmd=whoami 443 CORP\\ada 203.0.113.9 curl/8.0 https://example.test/ 500 19 64 4321\r\n\
#Fields: date time c-ip cs-uri-stem sc-status X-Forwarded-For x-custom\r\n\
2024-03-01 00:02:00 10.0.0.9 /health 204 198.51.100.7 hello\r\n\
2024-03-01 00:03:00 10.0.0.9 /short\r\n";

    #[test]
    fn each_request_is_an_entry_read_by_the_columns_above_it() {
        let entries = IisLogs
            .parse(&[SourceFile::from_bytes(SITE, IIS.as_bytes().to_vec())])
            .unwrap();
        crate::assert_declared_fields("iis_logs", &IIS_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let get = &entries[0];
        assert_eq!(get["line"], 5);
        assert_eq!(get["log"], "iis");
        assert_eq!(get["timestamp"], 1_709_251_200_000i64);
        assert_eq!(get["server_ip"], "10.0.0.5");
        assert_eq!(get["server_port"], 443);
        assert_eq!(get["method"], "GET");
        assert_eq!(get["uri"], "/index.html");
        assert_eq!(get["query"], Value::Null);
        assert_eq!(get["username"], Value::Null);
        assert_eq!(get["client_ip"], "203.0.113.9");
        assert_eq!(get["user_agent"], "Mozilla/5.0+(Windows+NT+10.0)");
        assert_eq!(get["status"], 200);
        assert_eq!(get["time_taken_ms"], 15);
        assert_eq!(get["other"], Value::Null);

        let post = &entries[1];
        assert_eq!(post["timestamp"], 1_709_251_260_000i64);
        assert_eq!(post["uri"], "/uploads/shell.aspx");
        assert_eq!(post["query"], "cmd=whoami");
        assert_eq!(post["username"], r"CORP\ada");
        assert_eq!(post["referer"], "https://example.test/");
        assert_eq!(post["status"], 500);
        assert_eq!(post["substatus"], 19);
        assert_eq!(post["win32_status"], 64);

        // After the columns change, lines are read by the new list.
        let health = &entries[2];
        assert_eq!(health["client_ip"], "10.0.0.9");
        assert_eq!(health["uri"], "/health");
        assert_eq!(health["status"], 204);
        assert_eq!(health["forwarded_for"], "198.51.100.7");
        assert_eq!(health["other"]["x-custom"], "hello");
        assert_eq!(health["method"], Value::Null);
        assert_eq!(health["error"], Value::Null);

        // A line cut short gives what it has and says so.
        let short = &entries[3];
        assert_eq!(short["uri"], "/short");
        assert_eq!(short["status"], Value::Null);
        assert_eq!(
            short["error"],
            "the line has 4 values where its columns are 7"
        );
    }

    #[test]
    fn requests_that_never_reached_a_site_are_read_too() {
        let log = "#Software: Microsoft HTTP API 2.0\r\n\
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename\r\n\
2024-03-01 00:00:00 203.0.113.9 51515 10.0.0.5 80 HTTP/1.1 GET /a%00b - 400 - URL -\r\n";
        let entries = IisLogs
            .parse(&[SourceFile::from_bytes(
                r"C:\Windows\System32\LogFiles\HTTPERR\httperr1.log",
                log.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("iis_logs", &IIS_FIELDS, &entries);
        assert_eq!(entries[0]["log"], "http errors");
        assert_eq!(entries[0]["client_port"], 51515);
        assert_eq!(entries[0]["http_version"], "HTTP/1.1");
        assert_eq!(entries[0]["uri"], "/a%00b");
        assert_eq!(entries[0]["status"], 400);
        assert_eq!(entries[0]["reason"], "URL");
        assert_eq!(entries[0]["queue"], Value::Null);
    }

    #[test]
    fn each_connection_the_firewall_logged_is_an_entry() {
        let log = "#Version: 1.5\r\n\
#Software: Microsoft Windows Firewall\r\n\
#Time Format: Local\r\n\
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\r\n\
\r\n\
2024-03-01 09:30:15 DROP TCP 203.0.113.9 10.0.0.5 51515 3389 52 S 123456 0 64240 - - - RECEIVE 4\r\n\
2024-03-01 09:30:16 ALLOW UDP 10.0.0.5 10.0.0.1 55000 53 0 - - - - - - - SEND 1234\r\n\
2024-03-01 09:30:17 DROP ICMP 10.0.0.7 10.0.0.5 - - 60 - - - - 8 0 - RECEIVE -\r\n";
        let entries = FirewallLog
            .parse(&[SourceFile::from_bytes(
                r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log",
                log.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("windows_firewall_log", &FIREWALL_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let drop = &entries[0];
        assert_eq!(drop["line"], 6);
        assert_eq!(drop["time_local"], "2024-03-01T09:30:15");
        assert_eq!(drop["action"], "DROP");
        assert_eq!(drop["protocol"], "TCP");
        assert_eq!(drop["src_ip"], "203.0.113.9");
        assert_eq!(drop["src_port"], 51515);
        assert_eq!(drop["dst_ip"], "10.0.0.5");
        assert_eq!(drop["dst_port"], 3389);
        assert_eq!(drop["size"], 52);
        assert_eq!(drop["tcp_flags"], "S");
        assert_eq!(drop["tcp_syn"], 123_456);
        assert_eq!(drop["tcp_win"], 64_240);
        assert_eq!(drop["direction"], "RECEIVE");
        assert_eq!(drop["pid"], 4);
        assert_eq!(entries[1]["action"], "ALLOW");
        assert_eq!(entries[1]["dst_port"], 53);
        assert_eq!(entries[1]["direction"], "SEND");
        assert_eq!(entries[2]["icmp_type"], 8);
        assert_eq!(entries[2]["icmp_code"], 0);
        assert_eq!(entries[2]["src_port"], Value::Null);
        assert_eq!(entries[2]["pid"], Value::Null);
    }

    #[test]
    fn what_is_not_a_log_is_said_and_never_a_panic() {
        // Lines with nothing above them to say what they are.
        let bare = "2024-03-01 00:00:00 a b c\r\n2024-03-01 00:00:01 a b c\r\n";
        let entries = IisLogs
            .parse(&[SourceFile::from_bytes(SITE, bare.as_bytes().to_vec())])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("columns"));

        // Something that is not text, and a line without end.
        let binary = FirewallLog
            .parse(&[SourceFile::from_bytes("pfirewall.log", vec![0u8; 4096])])
            .unwrap();
        assert_eq!(binary.len(), 1);
        assert!(binary[0]["error"].is_string());
        let endless = IisLogs
            .parse(&[SourceFile::from_bytes(SITE, vec![b'x'; LONGEST_LINE + 10])])
            .unwrap();
        assert_eq!(endless.len(), 1);
        assert!(endless[0]["error"].as_str().unwrap().contains("longer"));

        // A file that is not a log by its name is passed over, an empty
        // one has nothing, and a log cut anywhere is still read.
        assert!(IisLogs
            .parse(&[SourceFile::from_bytes(
                r"C:\inetpub\logs\x.txt",
                b"hi".to_vec()
            )])
            .unwrap()
            .is_empty());
        assert!(IisLogs
            .parse(&[SourceFile::from_bytes(SITE, Vec::new())])
            .unwrap()
            .is_empty());
        for end in (0..IIS.len()).step_by(17) {
            let cut = SourceFile::from_bytes(SITE, IIS.as_bytes()[..end].to_vec());
            let entries = IisLogs.parse(&[cut]).unwrap();
            crate::assert_declared_fields("iis_logs", &IIS_FIELDS, &entries);
        }
    }
}
