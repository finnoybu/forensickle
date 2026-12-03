//! Microsoft Defender's quarantine: what it removed, from where, and when.
//!
//! When Defender acts on a detection it moves what it found into
//! `ProgramData\Microsoft\Windows Defender\Quarantine`. The record of the
//! detection goes in `Entries`, named with the detection's ID; each file
//! removed goes in `ResourceData`, under a name the record gives. The
//! user's own list of what was caught (the protection history) can be
//! cleared; the quarantine is where the record and the file itself still
//! are until Defender purges them.
//!
//! Defender scrambles these files with RC4 under a key that is the same on
//! every machine. The key has been published by several forensic tools
//! and is used here to read the records. The layout was first set out by
//! others (see the project's parity notes); the reading is this
//! project's own.
//!
//! Contents that no record names are reported too, as an entry with no
//! detection: the record has gone and what it removed is still there.
//!
//! An entry is one thing that was removed: a file, as a rule. A detection
//! that removed several has an entry for each, carrying the same
//! detection. What was removed is described and hashed; its contents are
//! not written to the results.
//!
//! Fields:
//!   source               the record, in `Entries`
//!   quarantine_id        the detection's ID, which the record is named
//!                        with
//!   scan_id              the scan that found it
//!   quarantined          when it was removed
//!   threat_id, threat_name
//!                        what Defender took it for
//!   checksums_match      whether the record's two parts match the
//!                        checksums it carries for them
//!   resource_count       how many things the detection removed
//!   resource_type        what kind this one is: `file`, `regkey` and so
//!                        on, as Defender says
//!   path                 where it was
//!   physical_path        the same as Defender resolved it
//!   resource_id          the name its contents are kept under
//!   file_size            the file's size when it was removed
//!   file_created, file_accessed, file_modified
//!                        the file's own times, as they were then
//!   attributes           its attributes then, as Windows' number
//!   detection_context    as stored, in hex
//!   other_fields         every other field of the record, as its number
//!                        and its data in hex
//!   stored               whether the removed file's contents were among
//!                        the files read
//!   stored_source        the file they are in
//!   content_size, content_sha256
//!                        the removed file itself: its size and SHA-256,
//!                        from the contents kept
//!   owner_sid            the account that owned the file
//!   streams              any other streams the file had, by name
//!   zone_identifier      the file's note of where it came from, if it
//!                        had one: a download keeps its address there
//!   error                set where the record or the contents could not
//!                        be read whole; what was read is kept

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::lnk::bytes_of;
use crate::services::utf16;
use crate::srum::sid;
use crate::user_history::hex;
use crate::{ParseError, Parser, SourceFile};

pub struct DefenderQuarantine;

const FIELDS: [&str; 27] = [
    "source",
    "quarantine_id",
    "scan_id",
    "quarantined",
    "threat_id",
    "threat_name",
    "checksums_match",
    "resource_count",
    "resource_type",
    "path",
    "physical_path",
    "resource_id",
    "file_size",
    "file_created",
    "file_accessed",
    "file_modified",
    "attributes",
    "detection_context",
    "other_fields",
    "stored",
    "stored_source",
    "content_size",
    "content_sha256",
    "owner_sid",
    "streams",
    "zone_identifier",
    "error",
];

/// The key every copy of Defender scrambles its quarantine with.
const KEY: [u8; 256] = [
    0x1E, 0x87, 0x78, 0x1B, 0x8D, 0xBA, 0xA8, 0x44, 0xCE, 0x69, 0x70, 0x2C, 0x0C, 0x78, 0xB7, 0x86,
    0xA3, 0xF6, 0x23, 0xB7, 0x38, 0xF5, 0xED, 0xF9, 0xAF, 0x83, 0x53, 0x0F, 0xB3, 0xFC, 0x54, 0xFA,
    0xA2, 0x1E, 0xB9, 0xCF, 0x13, 0x31, 0xFD, 0x0F, 0x0D, 0xA9, 0x54, 0xF6, 0x87, 0xCB, 0x9E, 0x18,
    0x27, 0x96, 0x97, 0x90, 0x0E, 0x53, 0xFB, 0x31, 0x7C, 0x9C, 0xBC, 0xE4, 0x8E, 0x23, 0xD0, 0x53,
    0x71, 0xEC, 0xC1, 0x59, 0x51, 0xB8, 0xF3, 0x64, 0x9D, 0x7C, 0xA3, 0x3E, 0xD6, 0x8D, 0xC9, 0x04,
    0x7E, 0x82, 0xC9, 0xBA, 0xAD, 0x97, 0x99, 0xD0, 0xD4, 0x58, 0xCB, 0x84, 0x7C, 0xA9, 0xFF, 0xBE,
    0x3C, 0x8A, 0x77, 0x52, 0x33, 0x55, 0x7D, 0xDE, 0x13, 0xA8, 0xB1, 0x40, 0x87, 0xCC, 0x1B, 0xC8,
    0xF1, 0x0F, 0x6E, 0xCD, 0xD0, 0x83, 0xA9, 0x59, 0xCF, 0xF8, 0x4A, 0x9D, 0x1D, 0x50, 0x75, 0x5E,
    0x3E, 0x19, 0x18, 0x18, 0xAF, 0x23, 0xE2, 0x29, 0x35, 0x58, 0x76, 0x6D, 0x2C, 0x07, 0xE2, 0x57,
    0x12, 0xB2, 0xCA, 0x0B, 0x53, 0x5E, 0xD8, 0xF6, 0xC5, 0x6C, 0xE7, 0x3D, 0x24, 0xBD, 0xD0, 0x29,
    0x17, 0x71, 0x86, 0x1A, 0x54, 0xB4, 0xC2, 0x85, 0xA9, 0xA3, 0xDB, 0x7A, 0xCA, 0x6D, 0x22, 0x4A,
    0xEA, 0xCD, 0x62, 0x1D, 0xB9, 0xF2, 0xA2, 0x2E, 0xD1, 0xE9, 0xE1, 0x1D, 0x75, 0xBE, 0xD7, 0xDC,
    0x0E, 0xCB, 0x0A, 0x8E, 0x68, 0xA2, 0xFF, 0x12, 0x63, 0x40, 0x8D, 0xC8, 0x08, 0xDF, 0xFD, 0x16,
    0x4B, 0x11, 0x67, 0x74, 0xCD, 0x0B, 0x9B, 0x8D, 0x05, 0x41, 0x1E, 0xD6, 0x26, 0x2E, 0x42, 0x9B,
    0xA4, 0x95, 0x67, 0x6B, 0x83, 0x98, 0xDB, 0x2F, 0x35, 0xD3, 0xC1, 0xB9, 0xCE, 0xD5, 0x26, 0x36,
    0xF2, 0x76, 0x5E, 0x1A, 0x95, 0xCB, 0x7C, 0xA4, 0xC3, 0xDD, 0xAB, 0xDD, 0xBF, 0xF3, 0x82, 0x53,
];

/// RC4 under Defender's key. The same call scrambles and unscrambles.
fn rc4(data: &[u8]) -> Vec<u8> {
    let mut state: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(state[i]).wrapping_add(KEY[i]);
        state.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|byte| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(state[i as usize]);
            state.swap(i as usize, j as usize);
            byte ^ state[state[i as usize].wrapping_add(state[j as usize]) as usize]
        })
        .collect()
}

/// The checksum a record carries for each of its parts: CRC-32 without
/// the last step most uses of it take.
fn checksum(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    !crc.sum()
}

const HEADER: usize = 60;
const MAGIC: [u8; 4] = [0xDB, 0xE8, 0xC5, 0x01];

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
}

fn time_at(data: &[u8], at: usize) -> Option<i64> {
    u64_at(data, at).filter(|ticks| *ticks > 0).map(filetime_ms)
}

/// An ID as it is written: its first three parts stored backwards.
fn guid(b: &[u8]) -> Option<String> {
    (b.len() >= 16).then(|| {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}}}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            hex(&b[10..16]).to_uppercase()
        )
    })
}

/// Text ended by a zero byte, and where what follows it starts.
fn text_at(data: &[u8], at: usize) -> Option<(String, usize)> {
    let rest = data.get(at..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some((
        String::from_utf8_lossy(&rest[..end]).into_owned(),
        at + end + 1,
    ))
}

/// Text of two bytes to a character ended by a zero, and where what
/// follows it starts.
fn wide_at(data: &[u8], at: usize) -> Option<(String, usize)> {
    let rest = data.get(at..)?;
    let units = rest.chunks_exact(2).position(|pair| pair == [0, 0])?;
    Some((utf16(&rest[..units * 2]), at + units * 2 + 2))
}

/// A path without the prefix Windows puts on one it is not to interpret.
fn plain(path: String) -> String {
    path.strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(path)
}

/// What the kept contents of a removed file say of it.
#[derive(Default)]
struct Kept {
    size: Option<u64>,
    sha256: Option<String>,
    owner: Option<String>,
    streams: Vec<String>,
    zone: Option<String>,
    wrong: Option<String>,
}

/// The stream of a backed-up file that is the file's own contents, and
/// the one that is a named stream beside them.
const STREAM_DATA: u32 = 1;
const STREAM_NAMED: u32 = 4;

/// A removed file as Defender kept it: a short header, who may do what
/// with the file, then the file as Windows' own backup reads it, a stream
/// at a time.
fn kept(scrambled: &[u8]) -> Kept {
    let data = rc4(scrambled);
    let mut found = Kept::default();
    let Some(permissions) = u32_at(&data, 8).map(|size| size as usize) else {
        found.wrong = Some("the kept contents are too short to read".into());
        return found;
    };
    const BEFORE: usize = 0x14;
    if let Some(descriptor) = data.get(BEFORE..BEFORE + permissions) {
        // The owner is at the place the descriptor's fourth byte on says.
        found.owner = u32_at(descriptor, 4)
            .filter(|at| *at > 0)
            .and_then(|at| descriptor.get(at as usize..))
            .and_then(sid);
    }
    let mut at = BEFORE + permissions;
    while at + 20 <= data.len() {
        let (Some(kind), Some(size), Some(name_size)) = (
            u32_at(&data, at),
            u64_at(&data, at + 8),
            u32_at(&data, at + 16),
        ) else {
            break;
        };
        let name_at = at + 20;
        let body_at = name_at + name_size as usize;
        let Some(body) = usize::try_from(size)
            .ok()
            .and_then(|size| data.get(body_at..body_at.checked_add(size)?))
        else {
            found.wrong = Some(format!(
                "a stream at {at} of the kept contents runs past their end"
            ));
            break;
        };
        let name = data.get(name_at..body_at).map(utf16).unwrap_or_default();
        match kind {
            STREAM_DATA => {
                found.size = Some(size);
                found.sha256 = forensickle_core::hash::hash_reader(body)
                    .ok()
                    .map(|(sha256, _)| sha256);
            }
            STREAM_NAMED => {
                if name.to_ascii_lowercase().starts_with(":zone.identifier") {
                    found.zone = Some(String::from_utf8_lossy(body).trim().to_string());
                }
                found.streams.push(name);
            }
            _ => {}
        }
        at = body_at + body.len();
    }
    found
}

/// One thing a detection removed.
struct Resource {
    path: String,
    kind: String,
    fields: Vec<(u16, u16, Vec<u8>)>,
}

/// What follows the list of where each resource starts.
fn resource(data: &[u8], at: usize) -> Option<Resource> {
    let (path, after) = wide_at(data, at)?;
    let count = u16_at(data, after)?;
    let (kind, mut at) = text_at(data, after + 2)?;
    let mut fields = Vec::new();
    for _ in 0..count {
        // Each field starts on a multiple of four bytes.
        at = (at + 3) & !3;
        let size = u16_at(data, at)? as usize;
        let marked = u16_at(data, at + 2)?;
        let body = data.get(at + 4..at + 4 + size)?;
        fields.push((marked & 0x0FFF, marked >> 12, body.to_vec()));
        at += 4 + size;
    }
    Some(Resource {
        path: plain(path),
        kind,
        fields,
    })
}

// The fields of a resource that are known, by their number.
const FIELD_CONTENTS: u16 = 0x02;
const FIELD_ATTRIBUTES: u16 = 0x0A;
const FIELD_PHYSICAL_PATH: u16 = 0x0C;
const FIELD_CONTEXT: u16 = 0x0D;
const FIELD_CREATED: u16 = 0x0F;
const FIELD_ACCESSED: u16 = 0x10;
const FIELD_MODIFIED: u16 = 0x11;
const FIELD_SIZE: u16 = 0x12;

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source.original_path));
    entry
}

fn read_record(
    source: &SourceFile,
    data: &[u8],
    contents: &HashMap<String, &SourceFile>,
    used: &mut Vec<String>,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let mut first = blank(source);
    let fail = |entry: Map<String, Value>, reason: &str, entries: &mut Vec<Value>| {
        let mut entry = entry;
        entry.insert("error".into(), json!(reason));
        entries.push(Value::Object(entry));
    };
    let Some(header) = data.get(..HEADER).map(rc4) else {
        fail(first, "too short to be a quarantine record", entries);
        return Ok(());
    };
    if header[..4] != MAGIC {
        fail(
            first,
            "not a quarantine record: it does not begin as one does",
            entries,
        );
        return Ok(());
    }
    let size = |at: usize| u32_at(&header, at).unwrap_or(0) as usize;
    let (one, two) = (size(40), size(44));
    let Some(detection) = data.get(HEADER..HEADER + one).map(rc4) else {
        fail(first, "the record's first part runs past its end", entries);
        return Ok(());
    };
    first.insert("quarantine_id".into(), json!(guid(&detection)));
    first.insert("scan_id".into(), json!(detection.get(16..).and_then(guid)));
    first.insert("quarantined".into(), json!(time_at(&detection, 32)));
    first.insert("threat_id".into(), json!(u64_at(&detection, 40)));
    first.insert(
        "threat_name".into(),
        json!(text_at(&detection, 52).map(|(name, _)| name)),
    );
    let Some(removed) = data.get(HEADER + one..HEADER + one + two).map(rc4) else {
        first.insert("checksums_match".into(), json!(false));
        fail(first, "the record's second part runs past its end", entries);
        return Ok(());
    };
    first.insert(
        "checksums_match".into(),
        json!(
            Some(checksum(&detection)) == u32_at(&header, 48)
                && Some(checksum(&removed)) == u32_at(&header, 52)
        ),
    );
    let count = u32_at(&removed, 0).unwrap_or(0) as usize;
    first.insert("resource_count".into(), json!(count));
    if count == 0 {
        entries.push(Value::Object(first));
        return Ok(());
    }
    for index in 0..count {
        let mut entry = first.clone();
        let read = u32_at(&removed, 4 + index * 4).and_then(|at| resource(&removed, at as usize));
        let Some(read) = read else {
            fail(
                entry,
                &format!("resource {} of the record could not be read", index + 1),
                entries,
            );
            continue;
        };
        entry.insert("resource_type".into(), json!(read.kind));
        entry.insert("path".into(), json!(read.path));
        let mut other = Vec::new();
        let mut id = None;
        for (number, kind, body) in &read.fields {
            match *number {
                FIELD_CONTENTS => id = Some(hex(body).to_uppercase()),
                FIELD_ATTRIBUTES => {
                    entry.insert("attributes".into(), json!(u32_at(body, 0)));
                }
                FIELD_PHYSICAL_PATH => {
                    let path = utf16(body).trim_end_matches('\0').to_string();
                    entry.insert("physical_path".into(), json!(plain(path)));
                }
                FIELD_CONTEXT => {
                    entry.insert("detection_context".into(), json!(hex(body)));
                }
                FIELD_CREATED => {
                    entry.insert("file_created".into(), json!(time_at(body, 0)));
                }
                FIELD_ACCESSED => {
                    entry.insert("file_accessed".into(), json!(time_at(body, 0)));
                }
                FIELD_MODIFIED => {
                    entry.insert("file_modified".into(), json!(time_at(body, 0)));
                }
                FIELD_SIZE => {
                    entry.insert("file_size".into(), json!(u64_at(body, 0)));
                }
                _ => other.push(format!("{number:#04x} (kind {kind}): {}", hex(body))),
            }
        }
        entry.insert("other_fields".into(), json!(other));
        entry.insert("resource_id".into(), json!(id));
        // The contents are named for the resource, under a folder named
        // for its first two characters.
        let stored = id.as_ref().and_then(|id| contents.get(id));
        if id.is_some() {
            entry.insert("stored".into(), json!(stored.is_some()));
        }
        if let Some(stored) = stored {
            used.extend(id.clone());
            describe(&mut entry, stored)?;
        }
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// Adds what the kept contents of a removed file say of it.
fn describe(entry: &mut Map<String, Value>, stored: &SourceFile) -> Result<(), ParseError> {
    let read = kept(&bytes_of(stored)?);
    entry.insert("stored".into(), json!(true));
    entry.insert("stored_source".into(), json!(stored.original_path));
    entry.insert("content_size".into(), json!(read.size));
    entry.insert("content_sha256".into(), json!(read.sha256));
    entry.insert("owner_sid".into(), json!(read.owner));
    entry.insert("streams".into(), json!(read.streams));
    entry.insert("zone_identifier".into(), json!(read.zone));
    entry.insert("error".into(), json!(read.wrong));
    Ok(())
}

impl Parser for DefenderQuarantine {
    fn artifact_id(&self) -> &'static str {
        "defender_quarantine"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Which of the three folders a file is in, from its path.
        let folder = |source: &SourceFile, name: &str| {
            source
                .original_path
                .to_ascii_lowercase()
                .replace('/', "\\")
                .contains(&format!(r"\quarantine\{name}\"))
        };
        let mut contents: HashMap<String, &SourceFile> = HashMap::new();
        for source in sources.iter().filter(|s| folder(s, "resourcedata")) {
            if let Some(name) = source.original_path.rsplit(['\\', '/']).next() {
                contents.insert(name.to_uppercase(), source);
            }
        }
        let mut entries = Vec::new();
        let mut used = Vec::new();
        for source in sources.iter().filter(|s| folder(s, "entries")) {
            let data = bytes_of(source)?;
            read_record(source, &data, &contents, &mut used, &mut entries)?;
        }
        // Contents no record names: the record is gone and what it
        // removed is still here.
        let mut left: Vec<(&String, &&SourceFile)> = contents
            .iter()
            .filter(|(id, _)| !used.contains(id))
            .collect();
        left.sort_by_key(|(id, _)| id.as_str());
        for (id, stored) in left {
            let mut entry = blank(stored);
            entry.insert("resource_id".into(), json!(id));
            describe(&mut entry, stored)?;
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const FOLDER: &str = r"C:\ProgramData\Microsoft\Windows Defender\Quarantine";

    fn wide(text: &str) -> Vec<u8> {
        let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        out.extend([0, 0]);
        out
    }

    fn field(out: &mut Vec<u8>, number: u16, kind: u16, body: &[u8]) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend((body.len() as u16).to_le_bytes());
        out.extend((number | kind << 12).to_le_bytes());
        out.extend(body);
    }

    /// One thing removed, as a record's second part holds it.
    fn removed(path: &str, id: [u8; 20], size: u64) -> Vec<u8> {
        let mut out = wide(&format!(r"\\?\{path}"));
        out.extend(7u16.to_le_bytes());
        out.extend(b"file\0");
        field(&mut out, FIELD_CONTENTS, 4, &id);
        field(&mut out, FIELD_SIZE, 6, &size.to_le_bytes());
        field(&mut out, FIELD_MODIFIED, 6, &MARCH.to_le_bytes());
        field(&mut out, FIELD_CREATED, 6, &0u64.to_le_bytes());
        field(&mut out, FIELD_ATTRIBUTES, 3, &0x20u32.to_le_bytes());
        field(&mut out, FIELD_PHYSICAL_PATH, 2, &wide(path));
        field(&mut out, 0x0E, 5, &[0xAA, 0xBB]);
        // The next one starts on a multiple of four bytes, as a field
        // does.
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn record(threat: &str, resources: &[Vec<u8>]) -> Vec<u8> {
        let mut detection = vec![0x11; 16];
        detection.extend([0x22; 16]);
        detection.extend(MARCH.to_le_bytes());
        detection.extend(2_147_519_003u64.to_le_bytes());
        detection.extend(1u32.to_le_bytes());
        detection.extend(threat.as_bytes());
        detection.push(0);
        let mut second = (resources.len() as u32).to_le_bytes().to_vec();
        let mut at = 4 + 4 * resources.len();
        for one in resources {
            second.extend((at as u32).to_le_bytes());
            at += one.len();
        }
        for one in resources {
            second.extend(one);
        }
        let mut header = MAGIC.to_vec();
        header.extend([1, 0, 1, 0]);
        header.extend([0; 32]);
        header.extend((detection.len() as u32).to_le_bytes());
        header.extend((second.len() as u32).to_le_bytes());
        header.extend(checksum(&detection).to_le_bytes());
        header.extend(checksum(&second).to_le_bytes());
        header.extend([0xDB, 0xE8, 0xC5, 0x02]);
        let mut out = rc4(&header);
        out.extend(rc4(&detection));
        out.extend(rc4(&second));
        out
    }

    /// A removed file as it is kept: who owns it, its contents, and a
    /// note of where it came from.
    fn contents(body: &[u8], zone: Option<&str>) -> Vec<u8> {
        // An owner and nothing else: S-1-5-21-1-2-3-1001.
        let mut descriptor = vec![1, 0, 4, 0x80];
        descriptor.extend(20u32.to_le_bytes());
        descriptor.extend([0; 12]);
        descriptor.extend([1, 5, 0, 0, 0, 0, 0, 5]);
        for part in [21u32, 1, 2, 3, 1001] {
            descriptor.extend(part.to_le_bytes());
        }
        let mut out = 3u32.to_le_bytes().to_vec();
        out.extend(2u32.to_le_bytes());
        out.extend((descriptor.len() as u32).to_le_bytes());
        out.extend([0; 8]);
        out.extend(descriptor);
        let mut stream = |kind: u32, name: &str, body: &[u8]| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            out.extend(kind.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend((body.len() as u64).to_le_bytes());
            out.extend((name.len() as u32).to_le_bytes());
            out.extend(name);
            out.extend(body);
        };
        stream(STREAM_DATA, "", body);
        if let Some(zone) = zone {
            stream(STREAM_NAMED, ":Zone.Identifier:$DATA", zone.as_bytes());
        }
        rc4(&out)
    }

    fn sources() -> Vec<SourceFile> {
        let (first, second, orphan) = ([0xB0; 20], [0xC6; 20], [0xEE; 20]);
        let name = |id: [u8; 20]| hex(&id).to_uppercase();
        let entry = record(
            "Trojan:Win32/Example.A",
            &[
                removed(r"C:\Users\analyst\Downloads\invoice.exe", first, 9),
                removed(r"C:\Temp\copy.exe", second, 9),
            ],
        );
        vec![
            SourceFile::from_bytes(
                format!(r"{FOLDER}\Entries\{{11111111-1111-1111-1111-111111111111}}"),
                entry,
            ),
            SourceFile::from_bytes(
                format!(r"{FOLDER}\ResourceData\B0\{}", name(first)),
                contents(
                    b"MZ made up",
                    Some("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.example/invoice.exe\r\n"),
                ),
            ),
            // The second file's contents are gone; another's are here
            // with no record left for them.
            SourceFile::from_bytes(
                format!(r"{FOLDER}\ResourceData\EE\{}", name(orphan)),
                contents(b"left behind", None),
            ),
            SourceFile::from_bytes(format!(r"{FOLDER}\Resources\B0\{}", name(first)), vec![1, 2, 3]),
        ]
    }

    #[test]
    fn each_thing_removed_is_an_entry_with_the_detection_and_what_was_kept_of_it() {
        let entries = DefenderQuarantine.parse(&sources()).unwrap();
        crate::assert_declared_fields("defender_quarantine", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);

        let first = &entries[0];
        assert_eq!(
            first["quarantine_id"],
            "{11111111-1111-1111-1111-111111111111}"
        );
        assert_eq!(first["scan_id"], "{22222222-2222-2222-2222-222222222222}");
        assert_eq!(first["quarantined"], MARCH_MS);
        assert_eq!(first["threat_id"], 2_147_519_003u64);
        assert_eq!(first["threat_name"], "Trojan:Win32/Example.A");
        assert_eq!(first["checksums_match"], true);
        assert_eq!(first["resource_count"], 2);
        assert_eq!(first["resource_type"], "file");
        assert_eq!(first["path"], r"C:\Users\analyst\Downloads\invoice.exe");
        assert_eq!(
            first["physical_path"],
            r"C:\Users\analyst\Downloads\invoice.exe"
        );
        assert_eq!(first["resource_id"], "B0".repeat(20));
        assert_eq!(first["file_size"], 9);
        assert_eq!(first["file_modified"], MARCH_MS);
        assert_eq!(
            first["file_created"],
            Value::Null,
            "a time of nothing is no time"
        );
        assert_eq!(first["attributes"], 0x20);
        assert_eq!(first["other_fields"], json!(["0x0e (kind 5): aabb"]));
        // What was kept of it.
        assert_eq!(first["stored"], true);
        assert!(first["stored_source"]
            .as_str()
            .unwrap()
            .contains(r"ResourceData\B0"));
        assert_eq!(first["content_size"], 10);
        assert_eq!(
            first["content_sha256"],
            forensickle_core::hash::hash_reader(&b"MZ made up"[..])
                .unwrap()
                .0
        );
        assert_eq!(first["owner_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(first["streams"], json!([":Zone.Identifier:$DATA"]));
        assert!(first["zone_identifier"]
            .as_str()
            .unwrap()
            .contains("HostUrl=https://files.example/invoice.exe"));

        // Removed by the same detection, and its contents not among the
        // files read.
        let second = &entries[1];
        assert_eq!(second["threat_name"], "Trojan:Win32/Example.A");
        assert_eq!(second["path"], r"C:\Temp\copy.exe");
        assert_eq!(second["stored"], false);
        assert_eq!(second["content_sha256"], Value::Null);

        // Contents with no record.
        let orphan = &entries[2];
        assert_eq!(orphan["quarantine_id"], Value::Null);
        assert_eq!(orphan["resource_id"], "EE".repeat(20));
        assert_eq!(orphan["content_size"], 11);
        assert_eq!(orphan["owner_sid"], "S-1-5-21-1-2-3-1001");
        assert!(orphan["source"]
            .as_str()
            .unwrap()
            .contains(r"ResourceData\EE"));
    }

    #[test]
    fn damage_is_said_and_never_a_panic() {
        let whole = record(
            "Trojan:Win32/Example.A",
            &[removed(r"C:\Temp\a.exe", [1; 20], 1)],
        );
        let path = format!(r"{FOLDER}\Entries\{{11111111-1111-1111-1111-111111111111}}");
        for cut in 0..whole.len() {
            let source = SourceFile::from_bytes(path.clone(), whole[..cut].to_vec());
            let entries = DefenderQuarantine.parse(&[source]).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0]["error"].is_string(), "cut at {cut}");
        }
        // Changed after it was written: read, and said not to match.
        let mut changed = whole.clone();
        let last = changed.len() - 3;
        changed[last] ^= 0xFF;
        let entries = DefenderQuarantine
            .parse(&[SourceFile::from_bytes(path.clone(), changed)])
            .unwrap();
        assert_eq!(entries[0]["checksums_match"], false);
        // Something else in the folder.
        let other = SourceFile::from_bytes(path, vec![0x41; 200]);
        let entries = DefenderQuarantine.parse(&[other]).unwrap();
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("not a quarantine record"));
        // Kept contents cut short.
        let kept_whole = contents(b"0123456789", None);
        for cut in 0..kept_whole.len() {
            let _ = kept(&kept_whole[..cut]);
        }
    }

    /// Reads a real quarantine folder, for looking at by hand: set FK_QUARANTINE
    /// to the folder.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(folder) = std::env::var("FK_QUARANTINE") else {
            return;
        };
        let mut sources = Vec::new();
        let mut walk = vec![std::path::PathBuf::from(&folder)];
        while let Some(at) = walk.pop() {
            for entry in std::fs::read_dir(at).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk.push(path);
                } else {
                    let shown = format!(
                        r"C:\ProgramData\Microsoft\Windows Defender\Quarantine\{}",
                        path.strip_prefix(&folder).unwrap().display()
                    )
                    .replace('/', "\\");
                    sources.push(SourceFile::new(shown, path));
                }
            }
        }
        for entry in DefenderQuarantine.parse(&sources).unwrap() {
            println!("{entry}");
        }
    }
}
