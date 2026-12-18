//! The systemd journal: what Linux and the services on it logged.
//!
//! journald keeps its log in binary files under `/var/log/journal/<machine
//! id>/` (or `/run/log/journal/` where it is not kept across starts): the
//! current `system.journal` and `user-<uid>.journal`, older ones archived
//! beside them as `system@…journal`, and any it found unclean when it
//! started set aside as `…journal~`.
//!
//! A file is a header and then objects, each starting on an eight-byte
//! boundary with its type and size. An entry object lists the data
//! objects it is made of; a data object holds one field as `NAME=value`,
//! compressed with XZ, LZ4 or ZSTD where it was large. Since systemd 252
//! a file may be "compact", with 32-bit offsets in entries and arrays.
//! The file's indexes (hash tables and entry arrays) are not used: every
//! object is read in the order it was written, so a file whose indexes
//! were never finished, such as one set aside as unclean, still gives
//! every entry written whole.
//!
//! One entry for each journal entry. Entry fields:
//!   source           the journal file
//!   file_state       the file's state as its header gives it: `offline`
//!                    (closed cleanly), `online` (open, or not closed
//!                    cleanly) or `archived`
//!   seqnum           the entry's sequence number
//!   time             when it was logged, UTC epoch ms
//!   realtime_usec    the same in microseconds, as the file has it
//!   monotonic_usec   microseconds since the machine started
//!   boot_id          which start of the machine that is counted in
//!   hostname         `_HOSTNAME`
//!   priority         `PRIORITY`, 0 (emergency) to 7 (debug)
//!   facility         `SYSLOG_FACILITY`
//!   identifier       `SYSLOG_IDENTIFIER`: the name the program logged as
//!   pid, uid, gid    `_PID`, `_UID`, `_GID`: the process that logged
//!   comm, exe        `_COMM`, `_EXE`: its name and its program
//!   cmdline          `_CMDLINE`
//!   unit             `_SYSTEMD_UNIT`
//!   user_unit        `_SYSTEMD_USER_UNIT`
//!   transport        `_TRANSPORT`: `journal`, `syslog`, `stdout`,
//!                    `kernel`, `audit` or `driver`
//!   message          `MESSAGE`
//!   message_id       `MESSAGE_ID`
//!   fields           every other field of the entry, by name. A value
//!                    that is not text is given as `{"base64": …}`; a
//!                    field the entry has more than once is a list of
//!                    its values, in order
//!   error            what could not be read: a data object that is
//!                    damaged or cannot be decompressed. What could be
//!                    read is still given
//!
//! A field taken out by name and also given more than once keeps its
//! first value there and has the rest under its name in `fields`.

use std::collections::HashMap;
use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{ParseError, Parser, SourceFile};

const FIELDS: [&str; 24] = [
    "source",
    "file_state",
    "seqnum",
    "time",
    "realtime_usec",
    "monotonic_usec",
    "boot_id",
    "hostname",
    "priority",
    "facility",
    "identifier",
    "pid",
    "uid",
    "gid",
    "comm",
    "exe",
    "cmdline",
    "unit",
    "user_unit",
    "transport",
    "message",
    "message_id",
    "fields",
    "error",
];

/// Journal fields given an entry field of their own: the journal's name,
/// the entry's name, and whether the value is a number.
const NAMED: [(&str, &str, bool); 16] = [
    ("_HOSTNAME", "hostname", false),
    ("PRIORITY", "priority", true),
    ("SYSLOG_FACILITY", "facility", true),
    ("SYSLOG_IDENTIFIER", "identifier", false),
    ("_PID", "pid", true),
    ("_UID", "uid", true),
    ("_GID", "gid", true),
    ("_COMM", "comm", false),
    ("_EXE", "exe", false),
    ("_CMDLINE", "cmdline", false),
    ("_SYSTEMD_UNIT", "unit", false),
    ("_SYSTEMD_USER_UNIT", "user_unit", false),
    ("_TRANSPORT", "transport", false),
    ("MESSAGE", "message", false),
    ("MESSAGE_ID", "message_id", false),
    ("_BOOT_ID", "", false),
];

const SIGNATURE: &[u8; 8] = b"LPKSHHRH";

// Header flags that change how a file is read.
const INCOMPATIBLE_XZ: u32 = 1;
const INCOMPATIBLE_LZ4: u32 = 2;
const INCOMPATIBLE_KEYED_HASH: u32 = 4;
const INCOMPATIBLE_ZSTD: u32 = 8;
const INCOMPATIBLE_COMPACT: u32 = 16;
const INCOMPATIBLE_KNOWN: u32 = INCOMPATIBLE_XZ
    | INCOMPATIBLE_LZ4
    | INCOMPATIBLE_KEYED_HASH
    | INCOMPATIBLE_ZSTD
    | INCOMPATIBLE_COMPACT;

// Object types.
const OBJECT_DATA: u8 = 1;
const OBJECT_ENTRY: u8 = 3;
const OBJECT_TAG: u8 = 7;

// A data object's compression, in its flags.
const COMPRESSED_XZ: u8 = 1;
const COMPRESSED_LZ4: u8 = 2;
const COMPRESSED_ZSTD: u8 = 4;

/// The size of an object's own header: type, flags, six reserved bytes
/// and its size.
const OBJECT_HEADER: usize = 16;

/// The most one field is let grow to when it is decompressed. journald
/// itself refuses fields over 64 MiB.
const LARGEST_FIELD: u64 = 64 * 1024 * 1024;

pub struct SystemdJournal;

impl Parser for SystemdJournal {
    fn artifact_id(&self) -> &'static str {
        "systemd_journal"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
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
        let mut entries = 0u64;
        let mut damaged = 0u64;
        let mut unreadable = 0u64;
        for source in sources {
            let bytes = source.whole().map_err(|e| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            })?;
            match Journal::read(&bytes) {
                Ok(journal) => {
                    let found = journal.each(&source.original_path, sink)?;
                    entries += found.entries;
                    damaged += found.damaged;
                }
                Err(why) => {
                    unreadable += 1;
                    let mut entry = blank(&source.original_path);
                    entry.insert("error".into(), json!(why));
                    sink(Value::Object(entry))?;
                }
            }
        }
        Ok(json!({
            "entries": entries,
            "entries_with_errors": damaged,
            "files_unreadable": unreadable,
        }))
    }
}

/// An entry with every field present and empty.
fn blank(source: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source));
    entry
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Sixteen bytes as the journal writes an identifier: 32 hex digits.
fn id_at(bytes: &[u8], at: usize) -> Option<String> {
    let id = bytes.get(at..at.checked_add(16)?)?;
    Some(id.iter().map(|b| format!("{b:02x}")).collect())
}

/// What one file gave.
struct Found {
    entries: u64,
    damaged: u64,
}

/// One journal file, its header read.
struct Journal<'a> {
    bytes: &'a [u8],
    compact: bool,
    state: &'static str,
    /// Where objects begin and end.
    start: usize,
    end: usize,
}

impl<'a> Journal<'a> {
    fn read(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.get(..8) != Some(&SIGNATURE[..]) {
            return Err("not a journal file: its signature is not LPKSHHRH".into());
        }
        let incompatible = u32_at(bytes, 12).ok_or("the header is cut short")?;
        if incompatible & !INCOMPATIBLE_KNOWN != 0 {
            return Err(format!(
                "the header has flags this reader does not know (0x{:x}), \
                 from a newer systemd",
                incompatible & !INCOMPATIBLE_KNOWN
            ));
        }
        let state = match bytes.get(16) {
            Some(0) => "offline",
            Some(1) => "online",
            Some(2) => "archived",
            _ => "unknown",
        };
        let header_size = u64_at(bytes, 88).ok_or("the header is cut short")?;
        let arena_size = u64_at(bytes, 96).ok_or("the header is cut short")?;
        let start = usize::try_from(header_size).map_err(|_| "the header size is too large")?;
        if start < 208 || !start.is_multiple_of(8) {
            return Err(format!(
                "the header gives a size of {header_size}, which is not one"
            ));
        }
        // An unclean file can say its arena is smaller than what was
        // written to it, or larger than the file: read to the end of
        // either, whichever comes first, and let the objects say where
        // they stop.
        let end = usize::try_from(header_size.saturating_add(arena_size))
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = if state == "offline" || state == "archived" {
            end
        } else {
            bytes.len()
        };
        Ok(Journal {
            bytes,
            compact: incompatible & INCOMPATIBLE_COMPACT != 0,
            state,
            start,
            end,
        })
    }

    /// Every object, in the order written: its offset, type and size.
    fn objects(&self) -> impl Iterator<Item = (usize, u8, usize)> + '_ {
        let mut at = self.start;
        std::iter::from_fn(move || {
            if at.checked_add(OBJECT_HEADER)? > self.end {
                return None;
            }
            let kind = self.bytes[at];
            let size = usize::try_from(u64_at(self.bytes, at + 8)?).ok()?;
            // Unused space after the last object is zeros; anything that
            // is not an object of a known type and a sane size ends the
            // reading.
            if kind == 0 || kind > OBJECT_TAG || size < OBJECT_HEADER {
                return None;
            }
            let next = at.checked_add(size)?.checked_add(7)? & !7;
            if at + size > self.end {
                return None;
            }
            let object = (at, kind, size);
            at = next;
            Some(object)
        })
    }

    fn each(
        &self,
        source: &str,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Found, ParseError> {
        let mut found = Found {
            entries: 0,
            damaged: 0,
        };
        let mut fields: HashMap<usize, Result<(String, Vec<u8>), String>> = HashMap::new();
        let mut objects = Vec::new();
        for (at, kind, size) in self.objects() {
            if kind == OBJECT_ENTRY {
                objects.push((at, size));
            }
        }
        for (at, size) in objects {
            let entry = self.entry(source, at, size, &mut fields);
            if !entry["error"].is_null() {
                found.damaged += 1;
            }
            found.entries += 1;
            sink(entry)?;
        }
        Ok(found)
    }

    /// One entry object, and the fields it lists.
    fn entry(
        &self,
        source: &str,
        at: usize,
        size: usize,
        cache: &mut HashMap<usize, Result<(String, Vec<u8>), String>>,
    ) -> Value {
        let bytes = self.bytes;
        let mut entry = blank(source);
        entry.insert("file_state".into(), json!(self.state));
        let seqnum = u64_at(bytes, at + 16);
        let realtime = u64_at(bytes, at + 24);
        entry.insert("seqnum".into(), json!(seqnum));
        entry.insert("realtime_usec".into(), json!(realtime));
        entry.insert("time".into(), json!(realtime.map(|r| r / 1000)));
        entry.insert("monotonic_usec".into(), json!(u64_at(bytes, at + 32)));
        entry.insert("boot_id".into(), json!(id_at(bytes, at + 40)));

        let item = if self.compact { 4 } else { 16 };
        let mut problems: Vec<String> = Vec::new();
        let mut others: Map<String, Value> = Map::new();
        let mut taken: Vec<&str> = Vec::new();
        let items = size.saturating_sub(64) / item;
        for index in 0..items {
            let place = at + 64 + index * item;
            let offset = if self.compact {
                u32_at(bytes, place).map(|o| o as usize)
            } else {
                u64_at(bytes, place).and_then(|o| usize::try_from(o).ok())
            };
            let Some(offset) = offset else {
                problems.push(format!("item {index} is cut short"));
                continue;
            };
            let field = cache
                .entry(offset)
                .or_insert_with(|| self.data(offset))
                .clone();
            let (name, value) = match field {
                Ok(field) => field,
                Err(why) => {
                    problems.push(format!("field at offset {offset}: {why}"));
                    continue;
                }
            };
            let named = NAMED.iter().find(|(journal, _, _)| *journal == name);
            match named {
                // The boot is in the entry object itself.
                Some((_, "", _)) => {}
                Some((journal, ours, number)) if !taken.contains(journal) => {
                    taken.push(journal);
                    entry.insert((*ours).to_string(), named_value(&value, *number));
                }
                _ => add(&mut others, name, value_of(&value)),
            }
        }
        entry.insert("fields".into(), Value::Object(others));
        if !problems.is_empty() {
            entry.insert("error".into(), json!(problems.join("; ")));
        }
        Value::Object(entry)
    }

    /// One data object: the field it holds, as its name and its value.
    fn data(&self, at: usize) -> Result<(String, Vec<u8>), String> {
        let bytes = self.bytes;
        if !at.is_multiple_of(8) || at < self.start {
            return Err("not where an object can be".into());
        }
        let kind = *bytes.get(at).ok_or("past the end of the file")?;
        if kind != OBJECT_DATA {
            return Err(format!("an object of type {kind}, not a field"));
        }
        let flags = bytes[at + 1];
        let size = u64_at(bytes, at + 8)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or("its size is cut short")?;
        let payload_at = if self.compact { 72 } else { 64 };
        let payload = bytes
            .get(at + payload_at..at.checked_add(size).ok_or("its size is too large")?)
            .ok_or("it runs past the end of the file")?;
        let payload = match flags & (COMPRESSED_XZ | COMPRESSED_LZ4 | COMPRESSED_ZSTD) {
            0 => payload.to_vec(),
            COMPRESSED_ZSTD => zstd(payload)?,
            COMPRESSED_LZ4 => lz4(payload)?,
            COMPRESSED_XZ => xz(payload)?,
            other => return Err(format!("compression flags 0x{other:x} are not one kind")),
        };
        let equals = payload
            .iter()
            .position(|&b| b == b'=')
            .ok_or("it has no `=` between a name and a value")?;
        let name = String::from_utf8_lossy(&payload[..equals]).into_owned();
        Ok((name, payload[equals + 1..].to_vec()))
    }
}

/// A field's value: text where it is text, and base64 where it is not.
/// journalctl takes a value as text where it is UTF-8 and holds no
/// control characters but tab and newline.
fn value_of(value: &[u8]) -> Value {
    match std::str::from_utf8(value) {
        Ok(text)
            if !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t') =>
        {
            json!(text)
        }
        _ => json!({ "base64": base64(value) }),
    }
}

/// A value given a field of its own: a number where it is one, if it
/// should be.
fn named_value(value: &[u8], number: bool) -> Value {
    if number {
        if let Some(n) = std::str::from_utf8(value)
            .ok()
            .and_then(|t| t.trim().parse::<i64>().ok())
        {
            return json!(n);
        }
    }
    value_of(value)
}

/// A field into `fields`: a second value of the same name makes a list.
/// A field's own value is text or a base64 object, never a list, so a
/// list there is always one made here.
fn add(fields: &mut Map<String, Value>, name: String, value: Value) {
    match fields.get_mut(&name) {
        None => {
            fields.insert(name, value);
        }
        Some(Value::Array(list)) => list.push(value),
        Some(first) => {
            let first = first.take();
            fields.insert(name, json!([first, value]));
        }
    }
}

/// A ZSTD frame, decompressed.
fn zstd(payload: &[u8]) -> Result<Vec<u8>, String> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(payload)
        .map_err(|e| format!("its ZSTD frame cannot be read: {e}"))?;
    limited(decoder, "ZSTD")
}

/// An LZ4 block as journald writes one: its decompressed size as eight
/// bytes, then the block.
fn lz4(payload: &[u8]) -> Result<Vec<u8>, String> {
    let size = u64_at(payload, 0).ok_or("its LZ4 size is cut short")?;
    if size > LARGEST_FIELD {
        return Err(format!("it says it decompresses to {size} bytes"));
    }
    let out =
        crate::unified_log::lz4(&payload[8..], size as usize).ok_or("its LZ4 block is damaged")?;
    if out.len() as u64 != size {
        return Err(format!(
            "its LZ4 block gave {} bytes, not the {size} it says",
            out.len()
        ));
    }
    Ok(out)
}

/// An XZ stream, decompressed.
fn xz(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Limit(Vec::new());
    lzma_rs::xz_decompress(&mut std::io::BufReader::new(payload), &mut out)
        .map_err(|e| format!("its XZ stream cannot be read: {e}"))?;
    Ok(out.0)
}

/// Everything a reader gives, up to the largest a field may be.
fn limited(reader: impl Read, kind: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .take(LARGEST_FIELD + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("its {kind} data cannot be decompressed: {e}"))?;
    if out.len() as u64 > LARGEST_FIELD {
        return Err(format!(
            "it decompresses to more than {LARGEST_FIELD} bytes"
        ));
    }
    Ok(out)
}

/// A writer that refuses to hold more than the largest a field may be.
struct Limit(Vec<u8>);

impl std::io::Write for Limit {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if (self.0.len() + buf.len()) as u64 > LARGEST_FIELD {
            return Err(std::io::Error::other(format!(
                "it decompresses to more than {LARGEST_FIELD} bytes"
            )));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Bytes as base64, with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a made-up field is stored.
    #[derive(Clone, Copy)]
    enum Store {
        Plain,
        Zstd,
        Lz4,
        Xz,
    }

    /// A made-up journal file: compact or not, with entries of the given
    /// fields, each field stored as given. Hash tables and entry arrays are
    /// left out, as the reader does not use them.
    fn journal(compact: bool, state: u8, entries: &[&[(&str, Store)]]) -> Vec<u8> {
        let header_size = 272usize;
        let mut file = vec![0u8; header_size];
        file[..8].copy_from_slice(SIGNATURE);
        let mut incompatible = INCOMPATIBLE_KEYED_HASH | INCOMPATIBLE_ZSTD;
        if compact {
            incompatible |= INCOMPATIBLE_COMPACT;
        }
        file[12..16].copy_from_slice(&incompatible.to_le_bytes());
        file[16] = state;
        file[88..96].copy_from_slice(&(header_size as u64).to_le_bytes());

        let pad = |file: &mut Vec<u8>| {
            while !file.len().is_multiple_of(8) {
                file.push(0);
            }
        };
        let mut data: HashMap<String, usize> = HashMap::new();
        for (index, fields) in entries.iter().enumerate() {
            let mut offsets = Vec::new();
            for (field, store) in fields.iter() {
                let key = format!("{field}/{}", *store as u8);
                if let Some(&at) = data.get(&key) {
                    offsets.push(at);
                    continue;
                }
                let (flags, payload) = stored(field.as_bytes(), *store);
                let at = file.len();
                let payload_at = if compact { 72 } else { 64 };
                let mut object = vec![0u8; payload_at];
                object[0] = OBJECT_DATA;
                object[1] = flags;
                object.extend_from_slice(&payload);
                let size = object.len() as u64;
                object[8..16].copy_from_slice(&size.to_le_bytes());
                file.extend_from_slice(&object);
                pad(&mut file);
                data.insert(key, at);
                offsets.push(at);
            }
            let mut object = vec![0u8; 64];
            object[0] = OBJECT_ENTRY;
            object[16..24].copy_from_slice(&(index as u64 + 1).to_le_bytes());
            let realtime = 1_765_000_000_000_000u64 + index as u64 * 1_500;
            object[24..32].copy_from_slice(&realtime.to_le_bytes());
            object[32..40].copy_from_slice(&(5_000_000u64 + index as u64).to_le_bytes());
            object[40..56].copy_from_slice(&[0xab; 16]);
            for offset in offsets {
                if compact {
                    object.extend_from_slice(&(offset as u32).to_le_bytes());
                } else {
                    object.extend_from_slice(&(offset as u64).to_le_bytes());
                    object.extend_from_slice(&0u64.to_le_bytes());
                }
            }
            let size = object.len() as u64;
            object[8..16].copy_from_slice(&size.to_le_bytes());
            file.extend_from_slice(&object);
            pad(&mut file);
        }
        let arena = (file.len() - header_size) as u64;
        file[96..104].copy_from_slice(&arena.to_le_bytes());
        // Unused space after the last object, as a real file has.
        file.extend_from_slice(&[0u8; 64]);
        file
    }

    fn stored(field: &[u8], store: Store) -> (u8, Vec<u8>) {
        match store {
            Store::Plain => (0, field.to_vec()),
            Store::Zstd => {
                let mut out = Vec::new();
                ruzstd::encoding::compress(
                    field,
                    &mut out,
                    ruzstd::encoding::CompressionLevel::Fastest,
                );
                (COMPRESSED_ZSTD, out)
            }
            Store::Lz4 => {
                // One sequence of literals and nothing else is a valid
                // LZ4 block.
                let mut out = (field.len() as u64).to_le_bytes().to_vec();
                if field.len() >= 15 {
                    out.push(0xf0);
                    let mut rest = field.len() - 15;
                    while rest >= 255 {
                        out.push(255);
                        rest -= 255;
                    }
                    out.push(rest as u8);
                } else {
                    out.push((field.len() as u8) << 4);
                }
                out.extend_from_slice(field);
                (COMPRESSED_LZ4, out)
            }
            Store::Xz => {
                let mut out = Vec::new();
                lzma_rs::xz_compress(&mut std::io::BufReader::new(field), &mut out).unwrap();
                (COMPRESSED_XZ, out)
            }
        }
    }

    fn parse(file: Vec<u8>) -> Vec<Value> {
        let source = SourceFile::from_bytes("/var/log/journal/m/system.journal", file);
        let entries = SystemdJournal.parse(std::slice::from_ref(&source)).unwrap();
        crate::assert_declared_fields("systemd_journal", &FIELDS, &entries);
        entries
    }

    const SSH: &[(&str, Store)] = &[
        ("_BOOT_ID=abababababababababababababababab", Store::Plain),
        ("_HOSTNAME=example-host", Store::Plain),
        ("PRIORITY=6", Store::Plain),
        ("SYSLOG_FACILITY=4", Store::Plain),
        ("SYSLOG_IDENTIFIER=sshd", Store::Plain),
        ("_PID=4242", Store::Plain),
        ("_UID=0", Store::Plain),
        ("_COMM=sshd", Store::Plain),
        ("_EXE=/usr/sbin/sshd", Store::Plain),
        ("_SYSTEMD_UNIT=ssh.service", Store::Plain),
        ("_TRANSPORT=syslog", Store::Plain),
        (
            "MESSAGE=Accepted publickey for example from 192.0.2.10",
            Store::Plain,
        ),
        ("_SOURCE_REALTIME_TIMESTAMP=1765000000000000", Store::Plain),
    ];

    #[test]
    fn a_compact_file_gives_each_entry_with_its_fields_named() {
        let entries = parse(journal(true, 0, &[SSH, SSH]));
        assert_eq!(entries.len(), 2);
        let e = &entries[0];
        assert_eq!(e["file_state"], "offline");
        assert_eq!(e["seqnum"], 1);
        assert_eq!(e["realtime_usec"], 1_765_000_000_000_000u64);
        assert_eq!(e["time"], 1_765_000_000_000u64);
        assert_eq!(e["monotonic_usec"], 5_000_000);
        assert_eq!(e["boot_id"], "abababababababababababababababab");
        assert_eq!(e["hostname"], "example-host");
        assert_eq!(e["priority"], 6);
        assert_eq!(e["facility"], 4);
        assert_eq!(e["identifier"], "sshd");
        assert_eq!(e["pid"], 4242);
        assert_eq!(e["uid"], 0);
        assert_eq!(e["gid"], Value::Null);
        assert_eq!(e["exe"], "/usr/sbin/sshd");
        assert_eq!(e["unit"], "ssh.service");
        assert_eq!(e["transport"], "syslog");
        assert_eq!(
            e["message"],
            "Accepted publickey for example from 192.0.2.10"
        );
        assert_eq!(
            e["fields"],
            json!({ "_SOURCE_REALTIME_TIMESTAMP": "1765000000000000" })
        );
        assert_eq!(e["error"], Value::Null);
        assert_eq!(entries[1]["seqnum"], 2);
        assert_eq!(entries[1]["realtime_usec"], 1_765_000_000_001_500u64);
    }

    #[test]
    fn a_regular_file_reads_as_a_compact_one_does() {
        let mut regular = parse(journal(false, 2, &[SSH]));
        let mut compact = parse(journal(true, 2, &[SSH]));
        assert_eq!(regular[0]["file_state"], "archived");
        regular[0].as_object_mut().unwrap().remove("source");
        compact[0].as_object_mut().unwrap().remove("source");
        assert_eq!(regular, compact);
    }

    #[test]
    fn fields_compressed_each_way_read_as_plain_ones_do() {
        let long = format!(
            "MESSAGE={}",
            "a line long enough to be compressed ".repeat(40)
        );
        for store in [Store::Zstd, Store::Lz4, Store::Xz] {
            let fields: &[(&str, Store)] = &[(long.as_str(), store), ("_PID=7", store)];
            let entries = parse(journal(true, 0, &[fields]));
            assert_eq!(entries[0]["message"], &long["MESSAGE=".len()..]);
            assert_eq!(entries[0]["pid"], 7);
            assert_eq!(entries[0]["error"], Value::Null);
        }
    }

    #[test]
    fn a_value_that_is_not_text_is_given_as_base64_and_a_repeated_field_as_a_list() {
        let fields: &[(&str, Store)] = &[
            ("MESSAGE=first", Store::Plain),
            ("MESSAGE=second", Store::Plain),
            ("COREDUMP_SIGNAL=6", Store::Plain),
            ("COREDUMP_SIGNAL=11", Store::Plain),
            ("COREDUMP_SIGNAL=9", Store::Plain),
            ("BELL=\x07ring", Store::Plain),
        ];
        let entries = parse(journal(true, 0, &[fields]));
        let e = &entries[0];
        assert_eq!(e["message"], "first");
        assert_eq!(e["fields"]["MESSAGE"], "second");
        assert_eq!(e["fields"]["COREDUMP_SIGNAL"], json!(["6", "11", "9"]));
        assert_eq!(e["fields"]["BELL"], json!({ "base64": "B3Jpbmc=" }));
    }

    #[test]
    fn a_file_left_unclean_is_read_to_its_last_whole_object() {
        // An online file whose header still gives no arena: what was
        // written is read all the same.
        let mut file = journal(true, 1, &[SSH, SSH, SSH]);
        file[96..104].copy_from_slice(&0u64.to_le_bytes());
        let entries = parse(file.clone());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["file_state"], "online");

        // Cut off in the middle of the last entry: the two before it stay.
        let last_entry = file.len() - 64 - (64 + 4 * SSH.len()).div_ceil(8) * 8;
        file.truncate(last_entry + 20);
        assert_eq!(parse(file).len(), 2);
    }

    #[test]
    fn a_damaged_field_is_an_error_on_its_entry_and_the_rest_is_given() {
        let mut file = journal(true, 0, &[SSH]);
        // Point the entry's MESSAGE item at the header.
        let entry_at = file.len() - 64 - (64 + 4 * SSH.len()).div_ceil(8) * 8;
        let message_item = entry_at + 64 + 4 * 11;
        file[message_item..message_item + 4].copy_from_slice(&8u32.to_le_bytes());
        let entries = parse(file);
        assert_eq!(entries[0]["message"], Value::Null);
        assert_eq!(entries[0]["unit"], "ssh.service");
        assert!(entries[0]["error"].as_str().unwrap().contains("offset 8"));
    }

    #[test]
    fn what_is_not_a_journal_is_one_entry_saying_so() {
        let entries = parse(b"not a journal at all".to_vec());
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("LPKSHHRH"));

        let mut newer = journal(true, 0, &[SSH]);
        newer[12..16].copy_from_slice(&(INCOMPATIBLE_COMPACT | 1 << 10).to_le_bytes());
        let entries = parse(newer);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("newer systemd"));
    }

    #[test]
    fn base64_is_padded() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"\x00\xff\x10"), "AP8Q");
    }
}
