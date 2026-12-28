//! `web_server_logs`: the access and error logs of Apache, nginx and
//! Tomcat, the usual record of a break-in to a Linux server: the
//! requests that probed it, those that used a web shell, and data taken.
//!
//! Access logs in the forms the servers write by default, and most that
//! add to them: the common form (`%h %l %u %t "%r" %>s %b`), the combined
//! form (with the referer and user agent), Debian's `vhost_combined`
//! (with the site and port first), and RHEL's nginx `main` (with the
//! address a proxy says the request came from at the end). Error logs:
//! Apache's of 2.2 and 2.4, and nginx's. Rotated logs, compressed with
//! gzip or not, are read too.
//!
//! On Windows the same logs are read where the servers keep them: Apache
//! in `C:\Apache24\logs` (`access_log`, `error_log`), nginx in the
//! folder it was unpacked to, and Tomcat under `Program Files\Apache
//! Software Foundation\Tomcat 11.0\logs`. The lines are the same.
//!
//! One entry for each line:
//!   line                the line's number in its file, from 1
//!   server              `apache`, `nginx` or `tomcat`, from the folder
//!   log                 `access` or `error`, from the file's name
//!                       (`error` in it, or `access`), or else from the
//!                       line's form
//!   timestamp           UTC epoch ms: an access log's time has its zone
//!   time_written        an error log's time as written: it has no zone,
//!                       and is the server's local time
//!   site, server_port   in `vhost_combined`, the site and port
//!   client_ip, ident, remote_user
//!                       who sent the request, and the user it signed in
//!                       as, if any
//!   method, uri, query, http_version
//!                       the request line, split; a line that is not a
//!                       request (a probe sending bytes) is in `request`
//!   request             the request as sent, whole
//!   status, bytes_sent
//!   referer, user_agent
//!   forwarded_for       the last quoted field of a `main` line
//!   level, module, pid  of an error line
//!   client              the client an error line names
//!   message             the rest of an error line
//!   other               quoted fields after the user agent with no
//!                       column of their own
//!   text                the line as written
//!   error               what could not be read

use std::io::{BufRead, BufReader};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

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
    "server",
    "log",
    "timestamp",
    "time_written",
    "site",
    "server_port",
    "client_ip",
    "ident",
    "remote_user",
    "method",
    "uri",
    "query",
    "http_version",
    "request",
    "status",
    "bytes_sent",
    "referer",
    "user_agent",
    "forwarded_for",
    "level",
    "module",
    "pid",
    "client",
    "message",
    "other",
    "text",
    "error",
];

fn server_of(path: &str) -> &'static str {
    // Windows writes the folder as `Tomcat 11.0`.
    let path = path.to_ascii_lowercase();
    if path.contains("nginx") {
        "nginx"
    } else if path.contains("tomcat") {
        "tomcat"
    } else {
        "apache"
    }
}

/// A field of an access line: plain, `"quoted"` (with `\"` inside) or
/// `[bracketed]`.
#[derive(Debug, PartialEq)]
enum Field {
    Plain(String),
    Quoted(String),
    Bracketed(String),
}

fn fields_of(line: &str) -> Option<Vec<Field>> {
    let chars: Vec<char> = line.chars().collect();
    let mut at = 0;
    let mut out = Vec::new();
    while at < chars.len() {
        if chars[at] == ' ' {
            at += 1;
            continue;
        }
        match chars[at] {
            '"' => {
                at += 1;
                let mut text = String::new();
                loop {
                    let c = *chars.get(at)?;
                    at += 1;
                    match c {
                        '\\' => {
                            let next = *chars.get(at)?;
                            at += 1;
                            match next {
                                '"' | '\\' => text.push(next),
                                other => {
                                    text.push('\\');
                                    text.push(other);
                                }
                            }
                        }
                        '"' => break,
                        c => text.push(c),
                    }
                }
                out.push(Field::Quoted(text));
            }
            '[' => {
                let close = chars[at..].iter().position(|c| *c == ']')? + at;
                out.push(Field::Bracketed(chars[at + 1..close].iter().collect()));
                at = close + 1;
            }
            _ => {
                let start = at;
                while at < chars.len() && chars[at] != ' ' {
                    at += 1;
                }
                out.push(Field::Plain(chars[start..at].iter().collect()));
            }
        }
    }
    Some(out)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `10/Oct/2000:13:55:36 -0700`, as UTC epoch ms.
fn access_time(text: &str) -> Option<i64> {
    let (stamp, zone) = text.split_once(' ')?;
    let mut parts = stamp.splitn(3, '/');
    let day = parts.next()?;
    let name = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == name)? + 1;
    let rest = parts.next()?;
    let (year, clock) = rest.split_once(':')?;
    let zone = if zone.len() == 5 {
        format!("{}:{}", &zone[..3], &zone[3..])
    } else {
        zone.to_string()
    };
    crate::ai_tools::written_time(&format!("{year}-{month:02}-{:0>2}T{clock}{zone}", day))
}

fn put(entry: &mut Map<String, Value>, key: &str, value: Value) {
    entry.insert(key.into(), value);
}

fn dash(text: &str) -> Value {
    if text == "-" {
        Value::Null
    } else {
        json!(text)
    }
}

/// An access line, into `entry`; false if it is not one.
fn access(line: &str, entry: &mut Map<String, Value>) -> bool {
    let Some(fields) = fields_of(line) else {
        return false;
    };
    let Some(time_at) = fields.iter().position(|f| matches!(f, Field::Bracketed(_))) else {
        return false;
    };
    let plain = |i: usize| match fields.get(i) {
        Some(Field::Plain(text)) => Some(text.as_str()),
        _ => None,
    };
    let (site_at, host_at) = match time_at {
        3 => (None, 0),
        4 => (Some(0), 1),
        _ => return false,
    };
    if let Some(site) = site_at.and_then(plain) {
        let (name, port) = match site.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => (name, Some(port)),
            _ => (site, None),
        };
        put(entry, "site", json!(name));
        put(
            entry,
            "server_port",
            json!(port.and_then(|p| p.parse::<u64>().ok())),
        );
    }
    put(entry, "client_ip", json!(plain(host_at)));
    put(entry, "ident", plain(host_at + 1).map_or(Value::Null, dash));
    put(
        entry,
        "remote_user",
        plain(host_at + 2).map_or(Value::Null, dash),
    );
    if let Field::Bracketed(time) = &fields[time_at] {
        put(entry, "timestamp", json!(access_time(time)));
    }
    let mut rest = fields[time_at + 1..].iter();
    if let Some(Field::Quoted(request)) = rest.next() {
        put(entry, "request", json!(request));
        let words: Vec<&str> = request.split(' ').collect();
        if let [method, target, version] = words[..] {
            if version.starts_with("HTTP/") {
                put(entry, "method", json!(method));
                let (uri, query) = match target.split_once('?') {
                    Some((uri, query)) => (uri, Some(query)),
                    None => (target, None),
                };
                put(entry, "uri", json!(uri));
                put(entry, "query", json!(query));
                put(entry, "http_version", json!(version));
            }
        }
    } else {
        return false;
    }
    if let Some(Field::Plain(status)) = rest.next() {
        put(entry, "status", json!(status.parse::<u64>().ok()));
    }
    if let Some(Field::Plain(bytes)) = rest.next() {
        put(entry, "bytes_sent", json!(bytes.parse::<u64>().ok()));
    }
    let quoted: Vec<&str> = rest
        .filter_map(|f| match f {
            Field::Quoted(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    if let Some(referer) = quoted.first() {
        put(entry, "referer", dash(referer));
    }
    if let Some(agent) = quoted.get(1) {
        put(entry, "user_agent", dash(agent));
    }
    if let Some(forwarded) = quoted.get(2) {
        put(entry, "forwarded_for", dash(forwarded));
    }
    if quoted.len() > 3 {
        put(entry, "other", json!(quoted[3..]));
    }
    true
}

/// An Apache error line: `[time] [module:level] [pid N:tid M]
/// [client addr] message` (2.4), or `[time] [level] [client addr]
/// message` (2.2).
fn apache_error(line: &str, entry: &mut Map<String, Value>) -> bool {
    let mut rest = line;
    let mut brackets = Vec::new();
    while let Some(inner) = rest.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            break;
        };
        brackets.push(&inner[..close]);
        rest = inner[close + 1..].trim_start();
    }
    let Some(time) = brackets.first() else {
        return false;
    };
    put(entry, "time_written", json!(time));
    for bracket in &brackets[1..] {
        if let Some(pid) = bracket.strip_prefix("pid ") {
            let pid = pid.split(':').next().unwrap_or(pid);
            put(entry, "pid", json!(pid.parse::<u64>().ok()));
        } else if let Some(client) = bracket.strip_prefix("client ") {
            put(entry, "client", json!(client));
        } else if let Some((module, level)) = bracket.split_once(':') {
            put(entry, "module", json!(module));
            put(entry, "level", json!(level));
        } else if !bracket.contains(' ') {
            put(entry, "level", json!(bracket));
        }
    }
    put(entry, "message", json!(rest));
    true
}

/// An nginx error line: `2026/12/23 10:00:00 [error] 1234#1234: *5
/// message, client: 192.0.2.1, server: x, request: "GET / HTTP/1.1"`.
fn nginx_error(line: &str, entry: &mut Map<String, Value>) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 21 || bytes[4] != b'/' || bytes[7] != b'/' || bytes[10] != b' ' {
        return false;
    }
    put(entry, "time_written", json!(&line[..19]));
    let rest = line[19..].trim_start();
    let Some(rest) = rest.strip_prefix('[') else {
        return false;
    };
    let Some((level, rest)) = rest.split_once(']') else {
        return false;
    };
    put(entry, "level", json!(level));
    let rest = rest.trim_start();
    let rest = match rest.split_once(": ") {
        Some((process, after)) if process.contains('#') => {
            let pid = process.split('#').next().unwrap_or("");
            put(entry, "pid", json!(pid.parse::<u64>().ok()));
            after
        }
        _ => rest,
    };
    if let Some(at) = rest.find(", client: ") {
        let client = rest[at + 10..].split(',').next().unwrap_or("");
        put(entry, "client", json!(client));
    }
    if let Some(at) = rest.find(", request: \"") {
        let request = &rest[at + 12..];
        let request = request.split('"').next().unwrap_or("");
        put(entry, "request", json!(request));
    }
    put(entry, "message", json!(rest));
    true
}

pub struct WebServerLogs;

impl Parser for WebServerLogs {
    fn artifact_id(&self) -> &'static str {
        "web_server_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Macos, Platform::Windows]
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
        crate::drive_paths::with_slashes_each(sources, &[], sink, read_each)
    }
}

/// Reads each source, with any Windows path written with `/`.
fn read_each(
    sources: &[SourceFile],
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<Value, ParseError> {
    let mut lines = 0u64;
    let mut unread = 0u64;
    for source in sources {
        let server = server_of(&source.original_path);
        let file = source.original_path.rsplit('/').next().unwrap_or("");
        let error_log = file.contains("error");
        let access_log = file.contains("access");
        let opened = match source.open() {
            Ok(opened) => opened,
            Err(why) => {
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "server", json!(server));
                put(&mut entry, "error", json!(why.to_string()));
                sink(Value::Object(entry))?;
                continue;
            }
        };
        let mut reader = BufReader::new(opened);
        let gzip = reader
            .fill_buf()
            .map(|head| head.starts_with(&[0x1f, 0x8b]))
            .unwrap_or(false);
        let reader: Box<dyn BufRead> = if gzip {
            Box::new(BufReader::new(flate2::read::MultiGzDecoder::new(reader)))
        } else {
            Box::new(reader)
        };
        let mut reader = reader;
        let mut raw = Vec::new();
        let mut number = 0u64;
        loop {
            raw.clear();
            match reader.read_until(b'\n', &mut raw) {
                Ok(0) => break,
                Ok(_) => {}
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    put(&mut entry, "server", json!(server));
                    put(&mut entry, "error", json!(why.to_string()));
                    sink(Value::Object(entry))?;
                    break;
                }
            }
            number += 1;
            let text = String::from_utf8_lossy(&raw);
            let text = text.trim_end_matches(['\n', '\r']);
            if text.trim().is_empty() {
                continue;
            }
            lines += 1;
            let mut entry = begin(source, FIELDS);
            put(&mut entry, "line", json!(number));
            put(&mut entry, "server", json!(server));
            put(&mut entry, "text", json!(text));
            let error_form = text.starts_with('[')
                || (text.as_bytes().get(4) == Some(&b'/')
                    && text.as_bytes().get(13) == Some(&b':'));
            let read = if error_log || (error_form && !access_log) {
                put(&mut entry, "log", json!("error"));
                if text.starts_with('[') {
                    apache_error(text, &mut entry)
                } else if nginx_error(text, &mut entry) {
                    true
                } else {
                    // A line written before logging was set up, as
                    // Apache's `AH00558` at start.
                    put(&mut entry, "message", json!(text));
                    true
                }
            } else {
                put(&mut entry, "log", json!("access"));
                access(text, &mut entry)
            };
            if !read {
                unread += 1;
                put(
                    &mut entry,
                    "error",
                    json!("the line is in no form read here"),
                );
            }
            sink(Value::Object(entry))?;
        }
    }
    Ok(json!({"lines": lines, "not_read": unread}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let entries = WebServerLogs
            .parse(&[SourceFile::from_bytes(path, text.as_bytes().to_vec())])
            .unwrap();
        crate::assert_declared_fields("web_server_logs", FIELDS, &entries);
        entries
    }

    #[test]
    fn access_lines_in_each_form() {
        let entries = read(
            "/var/log/apache2/access.log",
            "192.0.2.7 - ada [23/Dec/2026:10:00:01 -0500] \"GET /shell.php?cmd=id HTTP/1.1\" 200 512 \"-\" \"curl/8.5.0\"\n\
example.invalid:443 192.0.2.8 - - [23/Dec/2026:15:00:02 +0000] \"POST /upload HTTP/2.0\" 201 - \"https://example.invalid/\" \"Mozilla/5.0 \\\"x\\\"\"\n\
192.0.2.9 - - [23/Dec/2026:15:00:03 +0000] \"\\x16\\x03\\x01\" 400 226\n\
192.0.2.10 - - [23/Dec/2026:15:00:04 +0000] \"GET / HTTP/1.0\" 304 0 \"-\" \"probe\" \"198.51.100.4\"\n\
not a log line\n",
        );
        assert_eq!(entries.len(), 5);
        let first = &entries[0];
        assert_eq!(first["server"], "apache");
        assert_eq!(first["log"], "access");
        assert_eq!(first["timestamp"], 1798038001000i64);
        assert_eq!(first["client_ip"], "192.0.2.7");
        assert_eq!(first["remote_user"], "ada");
        assert_eq!(first["method"], "GET");
        assert_eq!(first["uri"], "/shell.php");
        assert_eq!(first["query"], "cmd=id");
        assert_eq!(first["status"], 200);
        assert_eq!(first["bytes_sent"], 512);
        assert_eq!(first["referer"], Value::Null);
        assert_eq!(first["user_agent"], "curl/8.5.0");
        let second = &entries[1];
        assert_eq!(second["site"], "example.invalid");
        assert_eq!(second["server_port"], 443);
        assert_eq!(second["bytes_sent"], Value::Null);
        assert_eq!(second["user_agent"], "Mozilla/5.0 \"x\"");
        assert_eq!(second["timestamp"], 1798038002000i64);
        let probe = &entries[2];
        assert_eq!(probe["request"], "\\x16\\x03\\x01");
        assert_eq!(probe["method"], Value::Null);
        assert_eq!(probe["status"], 400);
        assert_eq!(entries[3]["forwarded_for"], "198.51.100.4");
        assert!(entries[4]["error"].is_string());
    }

    #[test]
    fn the_logs_where_windows_keeps_them() {
        let apache = read(
            r"C:\Apache24\logs\access_log",
            "192.0.2.7 - - [28/Dec/2026:12:33:53 +0000] \"POST /login HTTP/1.1\" 404 236\n",
        );
        assert_eq!(apache[0]["path"], r"C:\Apache24\logs\access_log");
        assert_eq!(apache[0]["server"], "apache");
        assert_eq!(apache[0]["log"], "access");
        assert_eq!(apache[0]["method"], "POST");
        let error = read(
            r"C:\Apache24\logs\error_log",
            "[Mon Dec 28 12:31:02.123456 2026] [mpm_winnt:notice] [pid 5648:tid 380] AH00455: Apache/2.4.72 (Win64) configured -- resuming normal operations\n",
        );
        assert_eq!(error[0]["log"], "error");
        assert_eq!(error[0]["module"], "mpm_winnt");
        assert_eq!(error[0]["pid"], 5648);
        let nginx = read(
            r"C:\nginx-1.31.11\logs\access.log",
            "192.0.2.8 - - [28/Dec/2026:12:33:54 +0000] \"GET / HTTP/1.1\" 200 896 \"-\" \"curl/8.23.0\"\n",
        );
        assert_eq!(nginx[0]["server"], "nginx");
        assert_eq!(nginx[0]["user_agent"], "curl/8.23.0");
        let tomcat = read(
            r"C:\Program Files\Apache Software Foundation\Tomcat 11.0\logs\localhost_access_log.2026-12-28.txt",
            "192.0.2.9 - admin [28/Dec/2026:12:56:10 +0000] \"GET /manager/html HTTP/1.1\" 401 2473\n",
        );
        assert_eq!(tomcat[0]["server"], "tomcat");
        assert_eq!(tomcat[0]["remote_user"], "admin");
        assert_eq!(tomcat[0]["status"], 401);
        assert!(tomcat[0]["error"].is_null());
    }

    #[test]
    fn error_lines_of_apache_and_nginx() {
        let apache = read(
            "/var/log/httpd/error_log",
            "[Wed Dec 23 10:00:00.123456 2026] [php:error] [pid 4242:tid 4243] [client 192.0.2.7:51000] PHP Warning: made up\n\
[Wed Dec 23 10:00:01 2026] [error] [client 192.0.2.8] File does not exist: /var/www/x\n\
AH00558: apache2: made up start-up line\n",
        );
        assert_eq!(apache[0]["time_written"], "Wed Dec 23 10:00:00.123456 2026");
        assert_eq!(apache[0]["module"], "php");
        assert_eq!(apache[0]["level"], "error");
        assert_eq!(apache[0]["pid"], 4242);
        assert_eq!(apache[0]["client"], "192.0.2.7:51000");
        assert_eq!(apache[0]["message"], "PHP Warning: made up");
        assert_eq!(apache[1]["level"], "error");
        assert_eq!(apache[1]["timestamp"], Value::Null);
        assert_eq!(apache[2]["log"], "error");
        assert_eq!(
            apache[2]["message"],
            "AH00558: apache2: made up start-up line"
        );
        assert_eq!(apache[2]["error"], Value::Null);
        let nginx = read(
            "/var/log/nginx/error.log",
            "2026/12/23 10:00:00 [error] 1234#1234: *5 open() \"/usr/share/nginx/html/x\" failed (2: No such file or directory), client: 192.0.2.7, server: localhost, request: \"GET /x HTTP/1.1\", host: \"example.invalid\"\n",
        );
        assert_eq!(nginx[0]["server"], "nginx");
        assert_eq!(nginx[0]["time_written"], "2026/12/23 10:00:00");
        assert_eq!(nginx[0]["level"], "error");
        assert_eq!(nginx[0]["pid"], 1234);
        assert_eq!(nginx[0]["client"], "192.0.2.7");
        assert_eq!(nginx[0]["request"], "GET /x HTTP/1.1");
    }

    #[test]
    fn a_rotated_log_compressed_with_gzip_is_read() {
        use std::io::Write;
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        packed
            .write_all(b"192.0.2.7 - - [23/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200 1\n")
            .unwrap();
        let bytes = packed.finish().unwrap();
        let entries = WebServerLogs
            .parse(&[SourceFile::from_bytes(
                "/var/log/nginx/access.log.2.gz",
                bytes,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["server"], "nginx");
        assert_eq!(entries[0]["status"], 200);
    }
}
