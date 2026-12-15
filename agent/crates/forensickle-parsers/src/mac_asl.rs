//! The Apple System Log: the messages programs sent to the system's log
//! before the unified log took its place, and that some still send.
//!
//! `asl_log`: one entry for each message.
//!   time            when it was sent
//!   message_id
//!   level           emergency, alert, critical, error, warning, notice,
//!                   info or debug
//!   flags           the record's flags, as a number
//!   host, sender, facility
//!   message
//!   pid, uid, gid   of the program that sent it
//!   ref_pid, ref_process  the program it was sent for, where one is named
//!   session
//!   read_uid, read_gid    who may read it; -1 is anyone
//!   extra           whatever else the message carries, by name
//!
//! `login_history`: one entry for each sign-in, sign-out and start the
//! log holds. The file of who is signed in begins again at each start;
//! these are what was written to it before, kept for a year.
//!   log             the name the record was sent under, utmpx or
//!                   lastlog. On the Mac this was written on, sign-ins
//!                   are under lastlog, and sign-outs and starts under
//!                   utmpx
//!   record_type, type_number  what the record is of: user_process is a
//!                   sign-in, dead_process a sign-out, boot_time a start
//!   user, line, id, pid, host
//!   time            when
//!   sender          the program that wrote it: login, sshd, sudo
//!
//! A file begins with `ASL DB`, its version, and where its first and
//! last messages are. Each message says where the next is. A text is
//! kept in the eight bytes that name it when it is short, and at the
//! place those bytes give when it is not. Every number is big-endian.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "time",
    "message_id",
    "level",
    "flags",
    "host",
    "sender",
    "facility",
    "message",
    "pid",
    "uid",
    "gid",
    "ref_pid",
    "ref_process",
    "session",
    "read_uid",
    "read_gid",
    "extra",
    "error",
];

const LEVELS: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "info",
    "debug",
];

/// The most messages read from one file: a file holds a day's.
const MOST: usize = 5_000_000;

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn be64(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// The text eight bytes name: in them, or at the place they give.
fn text(data: &[u8], named: u64) -> Option<String> {
    if named == 0 {
        return None;
    }
    let bytes = if named >> 63 == 1 {
        let inline = named.to_be_bytes();
        let length = usize::from(inline[0] & 0x7f).min(7);
        inline[1..1 + length].to_vec()
    } else {
        let at = usize::try_from(named).ok()?;
        // A text begins with its kind, 1, and its length with the zero
        // that ends it.
        if data.get(at..at + 2)? != [0, 1] {
            return None;
        }
        let length = be32(data, at + 2)? as usize;
        data.get(at + 6..at + 6 + length.checked_sub(1)?)?.to_vec()
    };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry
}

/// One message, and where the next is.
fn message(source: &SourceFile, data: &[u8], at: usize) -> Option<(Value, u64)> {
    let next = be64(data, at + 6)?;
    let count = be32(data, at + 62)? as usize;
    // The six texts a message names end at 114.
    data.get(at..at + 114)?;
    let seconds = be64(data, at + 22)?;
    let nanoseconds = be32(data, at + 30)?;
    let level = u16::from_be_bytes([data[at + 34], data[at + 35]]);
    let number = |place: usize| be32(data, at + place);
    let named = |place: usize| be64(data, at + place).and_then(|named| text(data, named));
    let mut extra = Map::new();
    for pair in 0..count / 2 {
        let place = at + 114 + 16 * pair;
        let (Some(key), Some(value)) = (be64(data, place), be64(data, place + 8)) else {
            break;
        };
        if let Some(key) = text(data, key) {
            extra.insert(key, json!(text(data, value)));
        }
    }
    let mut entry = blank(source);
    let time = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1000));
    entry.insert(
        "time".into(),
        json!(time.map(|time| time + i64::from(nanoseconds / 1_000_000))),
    );
    entry.insert("message_id".into(), json!(be64(data, at + 14)));
    entry.insert("level".into(), json!(LEVELS.get(usize::from(level))));
    entry.insert(
        "flags".into(),
        json!(u16::from_be_bytes([data[at + 36], data[at + 37]])),
    );
    entry.insert("host".into(), json!(named(66)));
    entry.insert("sender".into(), json!(named(74)));
    entry.insert("facility".into(), json!(named(82)));
    entry.insert("message".into(), json!(named(90)));
    entry.insert("pid".into(), json!(number(38)));
    entry.insert("uid".into(), json!(number(42)));
    entry.insert("gid".into(), json!(number(46)));
    entry.insert("read_uid".into(), json!(number(50).map(|id| id as i32)));
    entry.insert("read_gid".into(), json!(number(54).map(|id| id as i32)));
    entry.insert("ref_pid".into(), json!(number(58).filter(|pid| *pid != 0)));
    entry.insert("ref_process".into(), json!(named(98)));
    entry.insert("session".into(), json!(named(106)));
    entry.insert("extra".into(), json!((!extra.is_empty()).then_some(extra)));
    Some((Value::Object(entry), next))
}

pub struct AslLog;

impl Parser for AslLog {
    fn artifact_id(&self) -> &'static str {
        "asl_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let data = bytes_of(source)?;
            let fail = |why: &str, entries: &mut Vec<Value>| {
                let mut entry = blank(source);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            };
            if !data.starts_with(b"ASL DB") {
                fail(
                    "the file does not begin as a file of the system log does",
                    &mut entries,
                );
                continue;
            }
            if be32(&data, 12) != Some(2) {
                fail("the file is of a version that is not read", &mut entries);
                continue;
            }
            let mut at = be64(&data, 16).unwrap_or(0);
            let mut read = 0;
            // The first message is after the header; a place before
            // that, or one already passed, ends the reading.
            while at >= 80 && read < MOST {
                let found = usize::try_from(at)
                    .ok()
                    .and_then(|at| message(source, &data, at));
                let Some((entry, next)) = found else {
                    fail("a message is cut short", &mut entries);
                    break;
                };
                entries.push(entry);
                read += 1;
                if next <= at {
                    break;
                }
                at = next;
            }
        }
        Ok(entries)
    }
}

const LOGIN_FIELDS: &[&str] = &[
    "source",
    "log",
    "record_type",
    "type_number",
    "user",
    "line",
    "id",
    "pid",
    "time",
    "host",
    "sender",
    "error",
];

pub struct LoginHistory;

impl Parser for LoginHistory {
    fn artifact_id(&self) -> &'static str {
        "login_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        LOGIN_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for message in AslLog.parse(sources)? {
            let log = match message["facility"].as_str() {
                Some("com.apple.system.utmpx") => "utmpx",
                Some("com.apple.system.lastlog") => "lastlog",
                _ if !message["error"].is_null() => "",
                _ => continue,
            };
            let mut entry = Map::new();
            for field in LOGIN_FIELDS {
                entry.insert((*field).to_string(), Value::Null);
            }
            entry.insert("source".into(), message["source"].clone());
            entry.insert("error".into(), message["error"].clone());
            if !log.is_empty() {
                let said = |name: &str| message["extra"][name].as_str();
                let number = |name: &str| said(name).and_then(|number| number.parse::<i64>().ok());
                let kind = number("ut_type");
                let name = kind
                    .and_then(|kind| i16::try_from(kind).ok())
                    .and_then(crate::mac_startup::utmpx_type);
                // The record's own time; the message's where it has none.
                let time = number("ut_tv.tv_sec")
                    .map(|seconds| seconds * 1000 + number("ut_tv.tv_usec").unwrap_or(0) / 1000);
                entry.insert("log".into(), json!(log));
                entry.insert("record_type".into(), json!(name));
                entry.insert("type_number".into(), json!(kind));
                entry.insert("user".into(), json!(said("ut_user")));
                entry.insert("line".into(), json!(said("ut_line")));
                entry.insert("id".into(), json!(said("ut_id")));
                entry.insert("pid".into(), json!(number("ut_pid")));
                entry.insert("host".into(), json!(said("ut_host")));
                entry.insert(
                    "time".into(),
                    time.map_or(message["time"].clone(), |time| json!(time)),
                );
                entry.insert("sender".into(), message["sender"].clone());
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with the messages given: each is a time, a level, a short
    /// sender, a long message, and one more thing by name.
    fn file(messages: &[(u64, u16, &str, &str, (&str, &str))]) -> Vec<u8> {
        let mut data = b"ASL DB\0\0\0\0\0\0".to_vec();
        data.extend(2u32.to_be_bytes());
        data.resize(80, 0);
        let short = |text: &str| -> u64 {
            let mut bytes = [0u8; 8];
            bytes[0] = 0x80 | text.len() as u8;
            bytes[1..1 + text.len()].copy_from_slice(text.as_bytes());
            u64::from_be_bytes(bytes)
        };
        let long = |data: &mut Vec<u8>, text: &str| -> u64 {
            let at = data.len() as u64;
            data.extend([0, 1]);
            data.extend((text.len() as u32 + 1).to_be_bytes());
            data.extend(text.as_bytes());
            data.push(0);
            at
        };
        let mut places = Vec::new();
        for (number, (time, level, sender, said, (key, value))) in messages.iter().enumerate() {
            let said = long(&mut data, said);
            let value = long(&mut data, value);
            let at = data.len();
            places.push(at);
            data.extend([0, 0]);
            data.extend(0u32.to_be_bytes());
            data.extend(0u64.to_be_bytes());
            data.extend((number as u64 + 1).to_be_bytes());
            data.extend(time.to_be_bytes());
            data.extend(250_000_000u32.to_be_bytes());
            data.extend(level.to_be_bytes());
            data.extend(2u16.to_be_bytes());
            for id in [321u32, 501, 20, u32::MAX, 80, 0, 2] {
                data.extend(id.to_be_bytes());
            }
            for named in [short("mini"), short(sender), short("daemon"), said, 0, 0] {
                data.extend(named.to_be_bytes());
            }
            data.extend(short(key).to_be_bytes());
            data.extend(value.to_be_bytes());
            data.extend(0u64.to_be_bytes());
        }
        for pair in places.windows(2) {
            data[pair[0] + 6..pair[0] + 14].copy_from_slice(&(pair[1] as u64).to_be_bytes());
        }
        let first = places.first().copied().unwrap_or(0) as u64;
        data[16..24].copy_from_slice(&first.to_be_bytes());
        data
    }

    #[test]
    fn each_message_is_given_with_who_sent_it_and_what_it_carries() {
        let raw = file(&[
            (
                1_700_000_000,
                5,
                "sshd",
                "Accepted publickey for ada from 192.0.2.7",
                ("Port", "a value longer than eight bytes"),
            ),
            (
                1_700_000_060,
                3,
                "login",
                "a second message that is long",
                ("Kind", "another long value here"),
            ),
        ]);
        let entries = AslLog
            .parse(&[SourceFile::from_bytes(
                "/private/var/log/asl/2026.01.02.G80.asl",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("asl_log", AslLog.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (&first["time"], &first["message_id"], &first["level"]),
            (&json!(1_700_000_000_250i64), &json!(1), &json!("notice"))
        );
        assert_eq!(first["flags"], json!(2));
        assert_eq!(
            (&first["host"], &first["sender"], &first["facility"]),
            (&json!("mini"), &json!("sshd"), &json!("daemon"))
        );
        assert_eq!(
            first["message"],
            json!("Accepted publickey for ada from 192.0.2.7")
        );
        assert_eq!(
            (&first["pid"], &first["uid"], &first["gid"]),
            (&json!(321), &json!(501), &json!(20))
        );
        assert_eq!(
            (&first["read_uid"], &first["read_gid"], &first["ref_pid"]),
            (&json!(-1), &json!(80), &Value::Null)
        );
        assert_eq!(
            first["extra"],
            json!({ "Port": "a value longer than eight bytes" })
        );
        assert_eq!(
            (&entries[1]["level"], &entries[1]["sender"]),
            (&json!("error"), &json!("login"))
        );
    }

    #[test]
    fn a_file_that_is_not_one_or_is_cut_short_says_so() {
        let mut cut = file(&[
            (
                1_700_000_000,
                6,
                "one",
                "the first message, kept whole",
                ("K", "a long enough value"),
            ),
            (
                1_700_000_001,
                6,
                "two",
                "the second, which is lost",
                ("K", "a long enough value"),
            ),
        ]);
        cut.truncate(cut.len() - 60);
        let old = [
            b"ASL DB\0\0\0\0\0\0".as_slice(),
            &1u32.to_be_bytes(),
            &[0; 64],
        ]
        .concat();
        let entries = AslLog
            .parse(&[
                SourceFile::from_bytes("/private/var/log/asl/a.asl", b"plain text".to_vec()),
                SourceFile::from_bytes("/private/var/log/asl/b.asl", old),
                SourceFile::from_bytes("/private/var/log/asl/c.asl", cut),
            ])
            .unwrap();
        crate::assert_declared_fields("asl_log", AslLog.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("does not begin"));
        assert!(entries[1]["error"].as_str().unwrap().contains("version"));
        assert_eq!(
            (&entries[2]["sender"], &entries[2]["error"]),
            (&json!("one"), &Value::Null)
        );
        assert!(entries[3]["error"].as_str().unwrap().contains("cut short"));
    }

    #[test]
    fn a_sign_in_is_taken_from_the_messages_that_record_one() {
        let mut raw = file(&[
            (
                1_700_000_000,
                5,
                "login",
                "a message long enough to be kept apart",
                ("ut_user", "ada, a name made long"),
            ),
            (
                1_700_000_050,
                5,
                "other",
                "a message that is not of a sign-in",
                ("ut_user", "nobody at all here"),
            ),
        ]);
        // The facility of the first is made the one sign-ins are sent
        // under, kept at the end of the file as a long text.
        let at = raw.len() as u64;
        raw.extend([0, 1]);
        raw.extend(23u32.to_be_bytes());
        raw.extend(b"com.apple.system.utmpx\0");
        let first = u64::from_be_bytes(raw[16..24].try_into().unwrap()) as usize;
        raw[first + 82..first + 90].copy_from_slice(&at.to_be_bytes());
        let mut sources = vec![SourceFile::from_bytes(
            "/private/var/log/asl/BB.2027.01.31.G80.asl",
            raw,
        )];
        sources.push(SourceFile::from_bytes(
            "/private/var/log/asl/x.asl",
            b"plain".to_vec(),
        ));
        let entries = LoginHistory.parse(&sources).unwrap();
        crate::assert_declared_fields("login_history", LoginHistory.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (&first["log"], &first["user"], &first["sender"]),
            (
                &json!("utmpx"),
                &json!("ada, a name made long"),
                &json!("login")
            )
        );
        assert_eq!(
            (&first["time"], &first["record_type"], &first["pid"]),
            (&json!(1_700_000_000_250i64), &Value::Null, &Value::Null)
        );
        assert!(entries[1]["error"].is_string() && entries[1]["log"].is_null());
    }

    /// Reads the files in the folder `FS_ASL` names, and prints counts:
    /// for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_ASL") else {
            return;
        };
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|file| file.path().extension().is_some_and(|end| end == "asl"))
            .map(|file| {
                SourceFile::from_bytes(
                    file.path().to_string_lossy().into_owned(),
                    std::fs::read(file.path()).unwrap(),
                )
            })
            .collect();
        let entries = AslLog.parse(&sources).unwrap();
        let filled: Vec<String> = FIELDS
            .iter()
            .map(|field| {
                format!(
                    "{field} {}",
                    entries.iter().filter(|e| !e[*field].is_null()).count()
                )
            })
            .collect();
        let times: Vec<i64> = entries.iter().filter_map(|e| e["time"].as_i64()).collect();
        println!(
            "{} files, {} entries: {}",
            sources.len(),
            entries.len(),
            filled.join(", ")
        );
        println!(
            "times from {:?} to {:?}",
            times.iter().min(),
            times.iter().max()
        );
        let mut levels = std::collections::BTreeMap::new();
        for entry in &entries {
            *levels
                .entry(entry["level"].as_str().unwrap_or("none").to_string())
                .or_insert(0) += 1;
        }
        println!("{levels:?}");
        let mut kinds = std::collections::BTreeMap::new();
        for entry in &entries {
            let keys: Vec<&str> = entry["extra"]
                .as_object()
                .map(|extra| extra.keys().map(String::as_str).collect())
                .unwrap_or_default();
            *kinds
                .entry(format!(
                    "{} / {} / {}",
                    entry["facility"].as_str().unwrap_or("none"),
                    entry["sender"].as_str().unwrap_or("none"),
                    keys.join(",")
                ))
                .or_insert(0) += 1;
        }
        println!("{} kinds", kinds.len());
        let logins = LoginHistory.parse(&sources).unwrap();
        let filled: Vec<String> = LOGIN_FIELDS
            .iter()
            .map(|field| {
                format!(
                    "{field} {}",
                    logins.iter().filter(|e| !e[*field].is_null()).count()
                )
            })
            .collect();
        println!(
            "login_history {} entries: {}",
            logins.len(),
            filled.join(", ")
        );
        let mut types = std::collections::BTreeMap::new();
        for entry in &logins {
            *types
                .entry(format!(
                    "{} {}",
                    entry["log"].as_str().unwrap_or(""),
                    entry["record_type"].as_str().unwrap_or("none")
                ))
                .or_insert(0) += 1;
        }
        println!("{types:?}");
    }
}
