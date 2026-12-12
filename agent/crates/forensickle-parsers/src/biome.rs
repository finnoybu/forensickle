//! Biome: the record macOS keeps of what a person and the machine did,
//! for its own suggestions and Screen Time.
//!
//! From macOS 13 most of what `knowledgeC.db` held is kept here instead:
//! which application was in front and when, what was opened, when the
//! screen was locked, what was plugged in, notifications, and a good deal
//! more, each kind of event in a stream of its own. A stream is a folder,
//! `App.InFocus` for one, under `streams/restricted` or `streams/public`.
//! Its `local` folder holds what happened on this machine, `remote` holds
//! a folder for each of the person's other devices whose events came by
//! iCloud, and `tombstone` folders hold what was since removed. There is a
//! set for each user, in `~/Library/Biome`, and one for the machine, in
//! `/private/var/db/biome`.
//!
//! Each file is a run of records in a format called SEGB, of which there
//! are two versions:
//!
//!   version 1  a header of 56 bytes ending `SEGB`, whose first four bytes
//!              say where the records end. Each record has 32 bytes before
//!              its payload: length, state, two times, a checksum.
//!   version 2  begins `SEGB`, then the count of records. What is known
//!              about each record (where it ends, its state, its time) is
//!              in a table at the end of the file.
//!
//! A record's payload is a protocol buffer, a different one for each
//! stream, and Apple publishes none of them. It is read here for what it
//! holds without its fields' names: `fields` gives each value under its
//! field's number. What a number means in a stream has to be learned from
//! the data; the streams are not named field by field here yet.
//!
//! One entry for each record. Entry fields:
//!   source, username, user_sid   the file, and whose it is
//!   scope               `user`, or `system` for the machine's own
//!   access              `restricted` or `public`, as the folder says
//!   stream              the stream's name
//!   origin              `local`, `remote` or `tombstone`
//!   device              for `remote`, the folder named for the device
//!   format_version      1 or 2
//!   offset              where the record's payload begins in the file
//!   state               `written` or `deleted`; a number if another.
//!                       macOS writes zeros over a record it deletes, so
//!                       a deleted one says when it was written and how
//!                       long it was, and `fields` and `checksum_ok` are
//!                       empty
//!   time                when the record was written
//!   time_2              the second time a version 1 record carries
//!   size                the payload's length
//!   checksum_ok         true if the payload matches its checksum
//!   fields              the payload's values, each under its field's
//!                       number. Text is text, a message inside is read
//!                       the same way, and other bytes are hexadecimal,
//!                       shortened past 64 bytes. A number of 8 bytes is
//!                       given as the real number it most often is
//!   error               why a file or a payload could not be read
//!
//! Times are UTC epoch milliseconds.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::plist::mac_time;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct Biome;

const FIELDS: [&str; 17] = [
    "source",
    "username",
    "user_sid",
    "scope",
    "access",
    "stream",
    "origin",
    "device",
    "format_version",
    "offset",
    "state",
    "time",
    "time_2",
    "size",
    "checksum_ok",
    "fields",
    "error",
];

/// How deep a message inside a message is followed.
const DEPTH: usize = 12;

/// One record of a file.
struct Record<'a> {
    offset: usize,
    state: i32,
    time: Option<i64>,
    time_2: Option<i64>,
    stored: u32,
    payload: &'a [u8],
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    u32_at(bytes, at).map(|value| value as i32)
}

fn time_at(bytes: &[u8], at: usize) -> Option<i64> {
    let raw = u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?);
    let seconds = f64::from_bits(raw);
    (seconds != 0.0).then(|| mac_time(seconds)).flatten()
}

/// The checksum SEGB keeps of a payload: CRC-32, as zlib computes it.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Which version a file is, if it is SEGB at all.
fn version(bytes: &[u8]) -> Option<u8> {
    if bytes.starts_with(b"SEGB") && bytes.len() >= 32 {
        Some(2)
    } else if bytes.get(52..56) == Some(b"SEGB") {
        Some(1)
    } else {
        None
    }
}

/// The records of a version 1 file, and why reading stopped early if it
/// did.
fn version_1(bytes: &[u8]) -> (Vec<Record<'_>>, Option<String>) {
    let mut records = Vec::new();
    let end = u32_at(bytes, 0).map_or(0, |end| end as usize);
    if end > bytes.len() {
        return (
            records,
            Some("the file ends before its records are said to".into()),
        );
    }
    let mut at = 56;
    while at + 32 <= end {
        let length = i32_at(bytes, at).unwrap_or(-1);
        let start = at + 32;
        let Some(payload) = usize::try_from(length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .filter(|stop| *stop <= end)
            .and_then(|stop| bytes.get(start..stop))
        else {
            return (
                records,
                Some(format!("the record at {at} has a length that is not one")),
            );
        };
        let state = i32_at(bytes, at + 4).unwrap_or(0);
        // What is left of a file filled in advance is zeros.
        if length == 0 && state == 0 {
            break;
        }
        records.push(Record {
            offset: start,
            state,
            time: time_at(bytes, at + 8),
            time_2: time_at(bytes, at + 16),
            stored: u32_at(bytes, at + 24).unwrap_or(0),
            payload,
        });
        // Each record begins on a multiple of eight.
        at = (start + payload.len()).div_ceil(8) * 8;
    }
    (records, None)
}

/// The records of a version 2 file, and why reading stopped early if it
/// did.
fn version_2(bytes: &[u8]) -> (Vec<Record<'_>>, Option<String>) {
    const HEADER: usize = 32;
    let mut records = Vec::new();
    let count = i32_at(bytes, 4).unwrap_or(0);
    let Some(table) = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(16))
        .and_then(|size| bytes.len().checked_sub(size))
        .filter(|table| *table >= HEADER)
    else {
        return (
            records,
            Some("the file is too short for the records it counts".into()),
        );
    };
    // Where each record ends, counted from the end of the header, with
    // its state and its time. A slot not in use has neither.
    let mut slots: Vec<(usize, i32, Option<i64>)> = bytes[table..]
        .chunks_exact(16)
        .filter_map(|slot| {
            let state = i32_at(slot, 4)?;
            let end = usize::try_from(i32_at(slot, 0)?).ok()?;
            matches!(state, 1 | 3).then(|| (end, state, time_at(slot, 8)))
        })
        .collect();
    slots.sort_by_key(|slot| slot.0);
    let mut at = HEADER;
    let mut last: Option<(usize, usize)> = None;
    for (end, state, time) in slots {
        let stop = HEADER + end;
        // Two slots for one record: written, and later deleted.
        let (start, stop) = match last {
            Some((start, previous)) if previous == stop => (start, stop),
            _ => (at, stop),
        };
        if stop > table || stop < start + 8 {
            if stop > table {
                return (
                    records,
                    Some("a record is said to end past the records".into()),
                );
            }
            continue;
        }
        records.push(Record {
            offset: start + 8,
            state,
            time,
            time_2: None,
            stored: u32_at(bytes, start).unwrap_or(0),
            payload: &bytes[start + 8..stop],
        });
        last = Some((start, stop));
        // Each record begins on a multiple of four.
        at = HEADER + end.div_ceil(4) * 4;
    }
    (records, None)
}

fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Bytes whose meaning is not known: text if they are text, a message if
/// they read as one from end to end, and otherwise hexadecimal.
fn bytes_value(bytes: &[u8], depth: usize) -> Value {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let printable = !text.is_empty()
            && text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
        if printable {
            return json!(text);
        }
    }
    if !bytes.is_empty() && depth < DEPTH {
        if let Some(message) = message(bytes, depth + 1) {
            return Value::Object(message);
        }
    }
    let mut hex: String = bytes.iter().take(64).map(|b| format!("{b:02x}")).collect();
    if bytes.len() > 64 {
        hex.push_str(&format!("... ({} bytes)", bytes.len()));
    }
    json!(hex)
}

/// A protocol buffer read without its definition: each value under its
/// field's number, and a list where a number comes more than once.
/// Nothing if the bytes are not one from end to end.
fn message(bytes: &[u8], depth: usize) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    let mut at = 0;
    while at < bytes.len() {
        let key = varint(bytes, &mut at)?;
        let number = key >> 3;
        if number == 0 || number > 536_870_911 {
            return None;
        }
        let value = match key & 7 {
            0 => json!(varint(bytes, &mut at)?),
            1 => {
                let raw = u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?);
                at += 8;
                let real = f64::from_bits(raw);
                // Most are real numbers, times above all. One that is
                // not reads as a number absurdly large or small.
                if raw == 0 || (real.is_finite() && (1.0e-9..1.0e15).contains(&real.abs())) {
                    json!(real)
                } else {
                    json!(raw)
                }
            }
            2 => {
                let length = usize::try_from(varint(bytes, &mut at)?).ok()?;
                let held = bytes.get(at..at.checked_add(length)?)?;
                at += length;
                bytes_value(held, depth)
            }
            5 => {
                let raw = u32_at(bytes, at)?;
                at += 4;
                let real = f32::from_bits(raw);
                if raw == 0 || (real.is_finite() && (1.0e-6..1.0e9).contains(&real.abs())) {
                    json!(real)
                } else {
                    json!(raw)
                }
            }
            _ => return None,
        };
        match out.get_mut(&number.to_string()) {
            Some(Value::Array(list)) => list.push(value),
            Some(first) => *first = json!([first.take(), value]),
            None => {
                out.insert(number.to_string(), value);
            }
        }
    }
    Some(out)
}

/// What a file's path says about it: `access`, `stream`, `origin` and
/// `device`.
fn placed(path: &str) -> [Option<&str>; 4] {
    let mut parts = path
        .split('/')
        .skip_while(|part| *part != "streams")
        .skip(1);
    let access = parts.next();
    let stream = parts.next();
    let rest: Vec<&str> = parts.collect();
    // The file's own name is last and says nothing of this.
    let folders = &rest[..rest.len().saturating_sub(1)];
    let origin = if folders.contains(&"tombstone") {
        Some("tombstone")
    } else {
        folders.first().copied()
    };
    let device = (folders.first() == Some(&"remote"))
        .then(|| folders.get(1).copied())
        .flatten()
        .filter(|device| *device != "tombstone");
    [access, stream, origin, device]
}

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    let user = username_from_path(&source.original_path);
    let [access, stream, origin, device] = placed(&source.original_path);
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("username".into(), json!(user));
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert(
        "scope".into(),
        json!(if user.is_some() { "user" } else { "system" }),
    );
    entry.insert("access".into(), json!(access));
    entry.insert("stream".into(), json!(stream));
    entry.insert("origin".into(), json!(origin));
    entry.insert("device".into(), json!(device));
    entry
}

impl Parser for Biome {
    fn artifact_id(&self) -> &'static str {
        "biome"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            // A stream's folders also hold files that are not records: a
            // lock, a note of what was synced. An empty file is no record.
            let Some(version) = version(&bytes) else {
                if !bytes.is_empty() {
                    let mut entry = blank(source);
                    entry.insert("size".into(), json!(bytes.len()));
                    entry.insert(
                        "error".into(),
                        json!("not a file of records in a format that is read"),
                    );
                    entries.push(Value::Object(entry));
                }
                continue;
            };
            let (records, stopped) = match version {
                1 => version_1(&bytes),
                _ => version_2(&bytes),
            };
            for record in records {
                let mut entry = blank(source);
                entry.insert("format_version".into(), json!(version));
                entry.insert("offset".into(), json!(record.offset));
                entry.insert(
                    "state".into(),
                    match record.state {
                        1 => json!("written"),
                        3 => json!("deleted"),
                        other => json!(other),
                    },
                );
                entry.insert("time".into(), json!(record.time));
                entry.insert("time_2".into(), json!(record.time_2));
                entry.insert("size".into(), json!(record.payload.len()));
                // macOS writes zeros over a record it deletes: the record
                // is still counted, with its time, and holds nothing.
                if record.payload.iter().all(|byte| *byte == 0) {
                    entries.push(Value::Object(entry));
                    continue;
                }
                entry.insert(
                    "checksum_ok".into(),
                    json!(crc32(record.payload) == record.stored),
                );
                match message(record.payload, 0) {
                    Some(fields) => {
                        entry.insert("fields".into(), Value::Object(fields));
                    }
                    None => {
                        entry.insert(
                            "error".into(),
                            json!("the payload is not a protocol buffer"),
                        );
                    }
                }
                entries.push(Value::Object(entry));
            }
            if let Some(reason) = stopped {
                let mut entry = blank(source);
                entry.insert("format_version".into(), json!(version));
                entry.insert("error".into(), json!(reason));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARCH_MS: i64 = 1_709_251_200_000;
    const MARCH_MAC: f64 = (MARCH_MS - 978_307_200_000) as f64 / 1000.0;

    /// `{1: "com.example.notes", 2: 1, 3: <time>, 4: {1: "a", 1: "b"}}`
    fn payload() -> Vec<u8> {
        let mut out = vec![0x0a, 17];
        out.extend(b"com.example.notes");
        out.extend([0x10, 1, 0x19]);
        out.extend(MARCH_MAC.to_le_bytes());
        out.extend([0x22, 6, 0x0a, 1, b'a', 0x0a, 1, b'b']);
        out
    }

    fn file_1(records: &[(i32, &[u8])]) -> Vec<u8> {
        let mut out = vec![0u8; 56];
        out[52..].copy_from_slice(b"SEGB");
        for (state, payload) in records {
            out.extend((payload.len() as i32).to_le_bytes());
            out.extend(state.to_le_bytes());
            out.extend(MARCH_MAC.to_le_bytes());
            out.extend((MARCH_MAC + 1.0).to_le_bytes());
            out.extend(crc32(payload).to_le_bytes());
            out.extend(0i32.to_le_bytes());
            out.extend(*payload);
            out.resize(out.len().div_ceil(8) * 8, 0);
        }
        let end = out.len() as u32;
        out[..4].copy_from_slice(&end.to_le_bytes());
        // The rest of a file filled in advance.
        out.resize(out.len() + 64, 0);
        out
    }

    fn file_2(records: &[(i32, &[u8])]) -> Vec<u8> {
        let mut out = b"SEGB".to_vec();
        // A slot more than the records: one not in use.
        out.extend((records.len() as i32 + 1).to_le_bytes());
        out.extend(MARCH_MAC.to_le_bytes());
        out.extend([0u8; 16]);
        let mut table = Vec::new();
        for (state, payload) in records {
            out.extend(crc32(payload).to_le_bytes());
            out.extend(0i32.to_le_bytes());
            out.extend(*payload);
            table.extend((out.len() as i32 - 32).to_le_bytes());
            table.extend(state.to_le_bytes());
            table.extend(MARCH_MAC.to_le_bytes());
            out.resize(out.len().div_ceil(4) * 4, 0);
        }
        table.extend([0u8; 16]);
        out.extend(table);
        out
    }

    #[test]
    fn the_checksum_is_the_one_everything_else_calls_crc_32() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn both_versions_give_each_record_with_what_it_holds() {
        let payload = payload();
        let records: [(i32, &[u8]); 3] = [(1, &payload), (3, b"\x08\x05"), (3, &[0; 12])];
        let local = "/Users/ada/Library/Biome/streams/restricted/App.InFocus/local/730000000000001";
        let remote =
            "/private/var/db/biome/streams/public/Device.Power/remote/0A1B2C3D/730000000000002";
        let entries = Biome
            .parse(&[
                SourceFile::from_bytes(local, file_1(&records)),
                SourceFile::from_bytes(remote, file_2(&records)),
            ])
            .unwrap();
        crate::assert_declared_fields("biome", Biome.fields(), &entries);
        assert_eq!(entries.len(), 6);

        for (index, version) in [(0, 1), (3, 2)] {
            let first = &entries[index];
            assert_eq!(first["format_version"], version);
            assert_eq!(first["state"], "written");
            assert_eq!(first["time"], MARCH_MS);
            assert_eq!(first["size"], payload.len());
            assert_eq!(first["checksum_ok"], true);
            assert_eq!(
                first["fields"],
                json!({"1": "com.example.notes", "2": 1, "3": MARCH_MAC, "4": {"1": ["a", "b"]}})
            );
            let second = &entries[index + 1];
            assert_eq!(second["state"], "deleted");
            assert_eq!(second["fields"], json!({"1": 5}));
            assert_eq!(second["error"], Value::Null);
            // One macOS wrote zeros over.
            let wiped = &entries[index + 2];
            assert_eq!(wiped["state"], "deleted");
            assert_eq!(wiped["size"], 12);
            assert_eq!(wiped["time"], MARCH_MS);
            assert_eq!(wiped["fields"], Value::Null);
            assert_eq!(wiped["checksum_ok"], Value::Null);
            assert_eq!(wiped["error"], Value::Null);
        }
        assert_eq!(entries[0]["time_2"], MARCH_MS + 1000);
        assert_eq!(entries[3]["time_2"], Value::Null);

        assert_eq!(entries[0]["scope"], "user");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["access"], "restricted");
        assert_eq!(entries[0]["stream"], "App.InFocus");
        assert_eq!(entries[0]["origin"], "local");
        assert_eq!(entries[0]["device"], Value::Null);
        assert_eq!(entries[3]["scope"], "system");
        assert_eq!(entries[3]["access"], "public");
        assert_eq!(entries[3]["stream"], "Device.Power");
        assert_eq!(entries[3]["origin"], "remote");
        assert_eq!(entries[3]["device"], "0A1B2C3D");
    }

    #[test]
    fn what_is_not_records_or_is_cut_short_is_said_and_the_rest_kept() {
        let payload = payload();
        let records: [(i32, &[u8]); 2] = [(1, &payload), (1, b"\xff\xff\xff")];
        let folder = "/Users/ada/Library/Biome/streams/restricted/App.InFocus/local/";
        let whole = file_2(&records);
        let mut long = file_1(&records);
        long[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let entries = Biome
            .parse(&[
                SourceFile::from_bytes(format!("{folder}tombstone/1"), file_1(&records)),
                SourceFile::from_bytes(format!("{folder}2"), whole[..40].to_vec()),
                SourceFile::from_bytes(format!("{folder}3"), long),
                SourceFile::from_bytes(format!("{folder}lock"), b"something else".to_vec()),
                SourceFile::from_bytes(format!("{folder}empty"), Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields("biome", Biome.fields(), &entries);
        let errors: Vec<&str> = entries
            .iter()
            .map(|entry| entry["error"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(entries.len(), 5, "{errors:?}");
        assert_eq!(entries[0]["origin"], "tombstone");
        assert_eq!(errors[0], "");
        assert_eq!(errors[1], "the payload is not a protocol buffer");
        assert_eq!(entries[1]["checksum_ok"], true);
        assert!(!errors[2].is_empty());
        assert!(!errors[3].is_empty());
        assert_eq!(errors[4], "not a file of records in a format that is read");
    }
}
