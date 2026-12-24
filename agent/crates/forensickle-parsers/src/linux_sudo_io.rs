//! `sudo_sessions`: the sessions sudo recorded, keystrokes and screen
//! output included. With `log_input` or `log_output` set (or `LOG_INPUT`
//! and `LOG_OUTPUT` on a sudoers line), sudo keeps a folder for each
//! command it runs, by default under `/var/log/sudo-io` and numbered in
//! base 36 (`00/00/01`): who ran what, as whom, from where and when, and
//! what was typed and shown, with the timing `sudoreplay` plays it back
//! by. It is the one record on a Linux machine of what someone did
//! inside a root shell.
//!
//! The files are read whether sudo compressed them (`compress_io`, on by
//! default) or not. The newer `log.json` is read where sudo wrote one,
//! the older `log` otherwise.
//!
//! One entry for each session:
//!   session       the session's folder, as `sudoreplay` names it
//!                 (`00/00/01`)
//!   time          when the command was run, UTC epoch ms
//!   user          who ran sudo
//!   host          the machine it was run on, where sudo wrote it
//!   run_user      whom the command ran as
//!   run_group     the group it ran as, where one was asked for
//!   tty           the terminal sudo was run from
//!   cwd           the folder it was run from
//!   command       the program run, by its full path
//!   arguments     its arguments, the program's name first, where
//!                 `log.json` keeps them
//!   environment   the command's environment, where `log.json` keeps it
//!   rows, columns the terminal's size when it started
//!   duration      seconds from start to the last thing recorded
//!   input         what was typed (the terminal's input, and what was
//!                 piped in), the first 4 MiB; the files travel whole
//!                 when the profile collects them
//!   output        what the terminal showed, and what went to standard
//!                 output and error, the first 4 MiB, escape sequences
//!                 kept
//!   input_size, output_size  bytes recorded, uncompressed

use std::collections::BTreeMap;
use std::io::Read;

use flate2::read::MultiGzDecoder;
use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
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
    "session",
    "time",
    "user",
    "host",
    "run_user",
    "run_group",
    "tty",
    "cwd",
    "command",
    "arguments",
    "environment",
    "rows",
    "columns",
    "duration",
    "input",
    "output",
    "input_size",
    "output_size",
    "error",
];

/// The most of a session's input or output given as text.
const TEXT_LIMIT: usize = 4 * 1024 * 1024;

const PARTS: &[&str] = &[
    "log", "log.json", "timing", "ttyin", "ttyout", "stdin", "stdout", "stderr",
];

pub struct SudoSessions;

/// A file's bytes, uncompressed where sudo compressed it.
fn plain(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        MultiGzDecoder::new(bytes)
            .read_to_end(&mut out)
            .map_err(|e| format!("uncompressing: {e}"))?;
        Ok(out)
    } else {
        Ok(bytes.to_vec())
    }
}

/// The session's name as `sudoreplay` gives it: the folder below the
/// log folder, or below the folder named for the user.
fn session_of(folder: &str) -> String {
    let parts: Vec<&str> = folder.split('/').collect();
    let n = parts.len();
    if n >= 3
        && parts[n - 3..]
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        parts[n - 3..].join("/")
    } else {
        parts.last().copied().unwrap_or("").to_string()
    }
}

/// Seconds from the start to the last event the timing file records.
fn duration(timing: &str) -> Option<f64> {
    let mut total = 0f64;
    let mut any = false;
    for line in timing.lines() {
        let mut words = line.split_whitespace();
        let (Some(_kind), Some(delay)) = (words.next(), words.next()) else {
            continue;
        };
        if let Ok(delay) = delay.parse::<f64>() {
            total += delay;
            any = true;
        }
    }
    any.then_some((total * 1_000_000.0).round() / 1_000_000.0)
}

/// Text from the recorded streams, joined in the order given, capped.
fn joined(parts: &[Option<Vec<u8>>]) -> (Option<String>, Option<usize>) {
    let present: Vec<&Vec<u8>> = parts.iter().flatten().collect();
    if present.is_empty() {
        return (None, None);
    }
    let size: usize = present.iter().map(|p| p.len()).sum();
    let mut all = Vec::with_capacity(size.min(TEXT_LIMIT));
    for part in present {
        let room = TEXT_LIMIT.saturating_sub(all.len());
        all.extend_from_slice(&part[..part.len().min(room)]);
    }
    (Some(String::from_utf8_lossy(&all).into_owned()), Some(size))
}

impl Parser for SudoSessions {
    fn artifact_id(&self) -> &'static str {
        "sudo_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Each session's files, by folder.
        let mut sessions: BTreeMap<&str, BTreeMap<&str, &SourceFile>> = BTreeMap::new();
        for source in sources {
            let path = source.original_path.as_str();
            let name = file_name(path);
            if !PARTS.contains(&name) {
                continue;
            }
            let folder = path.rsplit_once('/').map(|(f, _)| f).unwrap_or("");
            sessions.entry(folder).or_default().insert(name, source);
        }
        let mut entries = Vec::new();
        for (folder, files) in sessions {
            let Some(head) = files
                .get("log.json")
                .or_else(|| files.get("log"))
                .or_else(|| files.get("timing"))
                .copied()
            else {
                continue;
            };
            let mut read = |name: &str| -> Option<Vec<u8>> {
                let source = files.get(name)?;
                match bytes_of(source)
                    .map_err(|e| e.to_string())
                    .and_then(|b| plain(&b))
                {
                    Ok(bytes) => Some(bytes),
                    Err(why) => {
                        entries.push(failed(source, FIELDS, why));
                        None
                    }
                }
            };
            let info_json = read("log.json");
            let info_text = if info_json.is_none() {
                read("log")
            } else {
                None
            };
            let timing = read("timing");
            let input = joined(&[read("ttyin"), read("stdin")]);
            let output = joined(&[read("ttyout"), read("stdout"), read("stderr")]);

            let mut entry = begin(head, FIELDS);
            entry.insert("session".into(), json!(session_of(folder)));
            if let Some(bytes) = info_json {
                match serde_json::from_slice::<Value>(&bytes) {
                    Ok(info) => {
                        let text = |key: &str| info.get(key).and_then(Value::as_str);
                        let seconds = info["timestamp"]["seconds"].as_i64();
                        let nanos = info["timestamp"]["nanoseconds"].as_i64().unwrap_or(0);
                        entry.insert(
                            "time".into(),
                            json!(seconds.map(|s| s * 1000 + nanos / 1_000_000)),
                        );
                        entry.insert("user".into(), json!(text("submituser")));
                        entry.insert("host".into(), json!(text("submithost")));
                        entry.insert("run_user".into(), json!(text("runuser")));
                        entry.insert("run_group".into(), json!(text("rungroup")));
                        entry.insert("tty".into(), json!(text("ttyname")));
                        entry.insert(
                            "cwd".into(),
                            json!(text("submitcwd").or_else(|| text("runcwd"))),
                        );
                        entry.insert("command".into(), json!(text("command")));
                        entry.insert(
                            "arguments".into(),
                            info.get("runargv").cloned().unwrap_or(Value::Null),
                        );
                        entry.insert(
                            "environment".into(),
                            info.get("runenv").cloned().unwrap_or(Value::Null),
                        );
                        entry.insert("rows".into(), json!(info["lines"].as_i64()));
                        entry.insert("columns".into(), json!(info["columns"].as_i64()));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(format!("log.json: {why}")));
                    }
                }
            } else if let Some(bytes) = info_text {
                // `seconds:user:run_user:run_group:tty[:rows:columns]`,
                // then the folder, then the command line.
                let text = String::from_utf8_lossy(&bytes);
                let mut lines = text.lines();
                let first: Vec<&str> = lines.next().unwrap_or("").split(':').collect();
                let field = |i: usize| first.get(i).copied().filter(|s| !s.is_empty());
                entry.insert(
                    "time".into(),
                    json!(field(0)
                        .and_then(|s| s.parse::<i64>().ok())
                        .map(|s| s * 1000)),
                );
                entry.insert("user".into(), json!(field(1)));
                entry.insert("run_user".into(), json!(field(2)));
                entry.insert("run_group".into(), json!(field(3)));
                entry.insert("tty".into(), json!(field(4)));
                entry.insert(
                    "rows".into(),
                    json!(field(5).and_then(|s| s.parse::<i64>().ok())),
                );
                entry.insert(
                    "columns".into(),
                    json!(field(6).and_then(|s| s.parse::<i64>().ok())),
                );
                entry.insert("cwd".into(), json!(lines.next()));
                entry.insert("command".into(), json!(lines.next()));
            }
            entry.insert(
                "duration".into(),
                json!(timing
                    .as_deref()
                    .and_then(|t| duration(&String::from_utf8_lossy(t)))),
            );
            entry.insert("input".into(), json!(input.0));
            entry.insert("input_size".into(), json!(input.1));
            entry.insert("output".into(), json!(output.0));
            entry.insert("output_size".into(), json!(output.1));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn a_json_session_compressed_and_an_old_one() {
        let folder = "/var/log/sudo-io/00/00/0A";
        let info = br#"{"timestamp":{"seconds":1798110000,"nanoseconds":250000000},"columns":80,"command":"/usr/bin/bash","lines":24,"runargv":["bash"],"runenv":["HOME=/root"],"runuser":"root","submitcwd":"/home/ada","submithost":"lab","submituser":"ada","ttyname":"/dev/pts/1"}"#;
        let sources = vec![
            SourceFile::from_bytes(format!("{folder}/log.json"), info.to_vec()),
            SourceFile::from_bytes(
                format!("{folder}/log"),
                b"1798110000:ada:root::/dev/pts/1:24:80\n/home/ada\n/usr/bin/bash\n".to_vec(),
            ),
            SourceFile::from_bytes(
                format!("{folder}/timing"),
                gz(b"4 0.010000 20\n3 1.500000 3\n4 0.250000 9\n"),
            ),
            SourceFile::from_bytes(format!("{folder}/ttyin"), gz(b"id\r")),
            SourceFile::from_bytes(
                format!("{folder}/ttyout"),
                gz(b"root@lab:~# id\r\nuid=0(root)\r\n"),
            ),
            SourceFile::from_bytes("/var/log/sudo-io/seq", b"00000B\n".to_vec()),
            SourceFile::from_bytes(
                "/var/log/sudo-io/00/00/01/log",
                b"1798100000:ada:root:wheel:/dev/pts/0\n/tmp\n/usr/bin/id -u\n".to_vec(),
            ),
        ];
        let entries = SudoSessions.parse(&sources).unwrap();
        assert_declared_fields("sudo_sessions", FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let old = &entries[0];
        assert_eq!(old["session"], "00/00/01");
        assert_eq!(old["time"], 1798100000000i64);
        assert_eq!(old["run_group"], "wheel");
        assert_eq!(old["cwd"], "/tmp");
        assert_eq!(old["command"], "/usr/bin/id -u");
        assert_eq!(old["rows"], Value::Null);
        let new = &entries[1];
        assert_eq!(new["path"], format!("{folder}/log.json"));
        assert_eq!(new["session"], "00/00/0A");
        assert_eq!(new["time"], 1798110000250i64);
        assert_eq!(new["user"], "ada");
        assert_eq!(new["host"], "lab");
        assert_eq!(new["run_user"], "root");
        assert_eq!(new["run_group"], Value::Null);
        assert_eq!(new["arguments"], json!(["bash"]));
        assert_eq!(new["environment"], json!(["HOME=/root"]));
        assert_eq!(new["rows"], 24);
        assert_eq!(new["duration"], 1.76);
        assert_eq!(new["input"], "id\r");
        assert_eq!(new["output"], "root@lab:~# id\r\nuid=0(root)\r\n");
        assert_eq!(new["output_size"], 29);
    }
}
