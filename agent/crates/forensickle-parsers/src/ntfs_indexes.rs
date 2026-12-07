//! The index of every folder on an NTFS volume (`$I30`), one entry for each
//! name in it, including names left behind by files that are gone.
//!
//! A folder's index lists what is in it, each name with a copy of the
//! file's times and size as they were when the name was last written. It
//! is kept in the folder's record while it is small and in index records
//! of 4 KiB once it is not. When a name is removed, the names after it move
//! up, and what was there stays in the unused end of the index record
//! (its slack) until it is written over: a file deleted from a folder can
//! still be named, with its times, long after its record in the file table
//! has been used again. An index record that is no longer in use at all
//! still holds the names it last had.
//!
//! The source is every folder's index gathered from the volume (see
//! `forensickle_core::ntfs_index`). A folder's path is put together from
//! the names and parents of the folders themselves.
//!
//! Field notes:
//!
//!   source            the volume's indexes, as collected
//!   directory         the folder's path
//!   directory_entry, directory_sequence
//!                     the folder's record in the file table
//!   location          "root" (in the folder's record) or "allocation"
//!                     (in its index records)
//!   offset            where the entry starts: in the root, or in the
//!                     folder's index records taken as one stream
//!   from_slack        found in the unused end of the root or of an index
//!                     record: a name that is no longer there
//!   record_in_use     whether the index record it is in is in use, from
//!                     the folder's bitmap; null for the root
//!   current           a name the folder has now: neither from slack nor
//!                     in an index record out of use
//!   entry, sequence   the record the name is for; for a name from slack,
//!                     only where what is left of the entry gives it
//!   name, name_type   the name, and which kind: "windows" (a long name),
//!                     "dos" (its short form), "windows_and_dos" (a name
//!                     that is both), "posix"
//!   path              the folder's path and the name
//!   parent_entry, parent_sequence
//!                     the folder the entry says it is in
//!   created, modified, record_changed, accessed
//!                     the times written with the name
//!   allocated_size, size
//!                     the sizes written with the name
//!   attributes, attribute_flags
//!                     the file's attributes, in words and as stored
//!   note              why something of the folder could not be read

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};

use forensickle_core::ntfs_index::{BLOCK, HEADER, MAGIC};
use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime_ms;
use crate::mft::flag_names;
use crate::{ParseError, Parser, SourceFile};

pub struct NtfsIndexes;

const FIELDS: [&str; 26] = [
    "source",
    "directory",
    "directory_entry",
    "directory_sequence",
    "location",
    "offset",
    "from_slack",
    "record_in_use",
    "current",
    "entry",
    "sequence",
    "name",
    "name_type",
    "path",
    "parent_entry",
    "parent_sequence",
    "created",
    "modified",
    "record_changed",
    "accessed",
    "allocated_size",
    "size",
    "attributes",
    "attribute_flags",
    "note",
    "parent_matches",
];

/// The record the root folder of a volume always has.
const ROOT: u64 = 5;
/// Where an index record's node header starts.
const NODE: usize = 0x18;
/// Times before 1980 or from 2108 on are not times a file was given.
const EARLIEST: u64 = 119_600_064_000_000_000;
const LATEST: u64 = 159_096_384_000_000_000;

impl Parser for NtfsIndexes {
    fn artifact_id(&self) -> &'static str {
        "ntfs_indexes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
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
        let mut totals = Totals::default();
        for source in sources {
            let io = |e: std::io::Error| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let drive = drive_of(&source.original_path);
            // First the folders' names and parents, for their paths.
            let mut folders: HashMap<u64, (u64, String)> = HashMap::new();
            let mut reader = source.open().map_err(io)?;
            let mut magic = [0u8; 8];
            reader.read_exact(&mut magic).map_err(io)?;
            if &magic != MAGIC {
                return Err(ParseError::Malformed(format!(
                    "{}: not a collection of folders' indexes",
                    source.original_path
                )));
            }
            while let Some(head) = header(&mut reader).map_err(io)? {
                let mut name = vec![0u8; head.name_units * 2];
                reader.read_exact(&mut name).map_err(io)?;
                folders.insert(head.entry, (head.parent & 0xFFFF_FFFF_FFFF, utf16(&name)));
                let rest = head.length - (HEADER + name.len()) as u64;
                reader.seek(SeekFrom::Current(rest as i64)).map_err(io)?;
            }
            let paths = Paths {
                folders: &folders,
                drive: &drive,
                known: HashMap::new(),
            };
            let mut paths = paths;
            // Then each folder's entries.
            let mut reader = source.open().map_err(io)?;
            reader.seek(SeekFrom::Start(8)).map_err(io)?;
            while let Some(head) = header(&mut reader).map_err(io)? {
                // Read as far as the header says and no room made before
                // the bytes are there: a header can say gigabytes.
                let body = head.length - HEADER as u64;
                let mut bytes = Vec::new();
                (&mut reader)
                    .take(body)
                    .read_to_end(&mut bytes)
                    .map_err(io)?;
                if bytes.len() as u64 != body {
                    return Err(io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "a folder's index is cut short",
                    )));
                }
                let mut p = 0;
                let mut take = |n: usize| {
                    let part = &bytes[p.min(bytes.len())..(p + n).min(bytes.len())];
                    p += n;
                    part
                };
                let _name = take(head.name_units * 2);
                let root = take(head.root);
                let bitmap = take(head.bitmap);
                let records = take(head.records);
                let note = String::from_utf8_lossy(take(head.note)).into_owned();
                let folder = Folder {
                    source: &source.original_path,
                    path: paths.of(head.entry),
                    entry: head.entry,
                    sequence: head.sequence,
                    note: (!note.is_empty()).then_some(note),
                };
                totals.folders += 1;
                if folder.note.is_some() {
                    totals.folders_not_wholly_read += 1;
                }
                let found = read_folder(&folder, root, bitmap, records, &mut totals);
                if found.is_empty() && folder.note.is_some() {
                    sink(folder.entry_with(None))?;
                }
                for entry in found {
                    totals.count(&entry);
                    sink(entry)?;
                }
            }
        }
        Ok(json!({
            "folders": totals.folders,
            "folders_not_wholly_read": totals.folders_not_wholly_read,
            "names_current": totals.current,
            "names_from_slack": totals.slack,
            "names_in_records_out_of_use": totals.out_of_use,
            "index_records_unreadable": totals.unreadable,
        }))
    }
}

#[derive(Default)]
struct Totals {
    folders: u64,
    folders_not_wholly_read: u64,
    current: u64,
    slack: u64,
    out_of_use: u64,
    unreadable: u64,
}

impl Totals {
    fn count(&mut self, entry: &Value) {
        if entry["current"] == true {
            self.current += 1;
        } else if entry["from_slack"] == true {
            self.slack += 1;
        } else if entry["record_in_use"] == false {
            self.out_of_use += 1;
        }
    }
}

struct Head {
    length: u64,
    entry: u64,
    sequence: u16,
    name_units: usize,
    parent: u64,
    root: usize,
    bitmap: usize,
    records: usize,
    note: usize,
}

/// The next folder's header, or `None` at the end.
fn header(reader: &mut dyn Read) -> std::io::Result<Option<Head>> {
    let mut h = [0u8; HEADER];
    let mut done = 0;
    while done < HEADER {
        match reader.read(&mut h[done..])? {
            0 if done == 0 => return Ok(None),
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "a folder's header is cut short",
                ))
            }
            n => done += n,
        }
    }
    if &h[..4] != BLOCK {
        return Err(std::io::Error::other(
            "a folder's header is not where it should be",
        ));
    }
    let u64_at = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().expect("8 bytes"));
    let u32_at =
        |at: usize| u32::from_le_bytes(h[at..at + 4].try_into().expect("4 bytes")) as usize;
    let head = Head {
        length: u64_at(4),
        entry: u64_at(12),
        sequence: u16::from_le_bytes([h[20], h[21]]),
        name_units: u16::from_le_bytes([h[22], h[23]]) as usize,
        parent: u64_at(24),
        root: u32_at(32),
        bitmap: u32_at(36),
        records: u64_at(40) as usize,
        note: u32_at(48),
    };
    // Added so that parts too large to be true are a mismatch and nothing
    // worse.
    let parts = [
        HEADER,
        head.name_units * 2,
        head.root,
        head.bitmap,
        head.records,
        head.note,
    ]
    .iter()
    .fold(0u64, |sum, part| sum.saturating_add(*part as u64));
    if parts != head.length {
        return Err(std::io::Error::other(
            "a folder's parts do not add up to its length",
        ));
    }
    Ok(Some(head))
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The drive a source names: `C:` for `C:\$I30`.
fn drive_of(path: &str) -> String {
    let path = path.trim_start_matches(r"\\?\");
    match path.rsplit_once(['\\', '/']) {
        Some((root, _)) => root.to_string(),
        None => String::new(),
    }
}

/// Folders' paths, put together from their names and parents.
struct Paths<'a> {
    folders: &'a HashMap<u64, (u64, String)>,
    drive: &'a str,
    known: HashMap<u64, String>,
}

impl Paths<'_> {
    fn of(&mut self, entry: u64) -> String {
        if let Some(path) = self.known.get(&entry) {
            return path.clone();
        }
        let mut parts = Vec::new();
        let mut at = entry;
        let mut seen = HashSet::new();
        let path = loop {
            if at == ROOT {
                parts.reverse();
                let mut path = format!("{}\\", self.drive);
                path.push_str(&parts.join("\\"));
                break path;
            }
            let Some((parent, name)) = self.folders.get(&at) else {
                parts.reverse();
                break format!(
                    "{}\\[unknown folder {at}]\\{}",
                    self.drive,
                    parts.join("\\")
                )
                .trim_end_matches('\\')
                .to_string();
            };
            if !seen.insert(at) || parts.len() > 512 {
                parts.reverse();
                break format!("{}\\[loop]\\{}", self.drive, parts.join("\\"));
            }
            parts.push(name.clone());
            at = *parent;
        };
        self.known.insert(entry, path.clone());
        path
    }
}

struct Folder<'a> {
    source: &'a str,
    path: String,
    entry: u64,
    sequence: u16,
    note: Option<String>,
}

/// Where in a folder's index an entry was found.
struct Place {
    location: &'static str,
    offset: usize,
    from_slack: bool,
    record_in_use: Option<bool>,
}

impl Folder<'_> {
    /// An entry for the folder with nothing of a name, or for the name
    /// given.
    fn entry_with(&self, found: Option<(&Place, &Name)>) -> Value {
        let mut out = serde_json::Map::new();
        for field in FIELDS {
            out.insert(field.to_string(), Value::Null);
        }
        out.insert("source".into(), json!(self.source));
        out.insert("directory".into(), json!(self.path));
        out.insert("directory_entry".into(), json!(self.entry));
        out.insert("directory_sequence".into(), json!(self.sequence));
        out.insert("note".into(), json!(self.note));
        if let Some((place, name)) = found {
            let path = if self.path.ends_with('\\') {
                format!("{}{}", self.path, name.name)
            } else {
                format!("{}\\{}", self.path, name.name)
            };
            out.insert("location".into(), json!(place.location));
            out.insert("offset".into(), json!(place.offset));
            out.insert("from_slack".into(), json!(place.from_slack));
            out.insert("record_in_use".into(), json!(place.record_in_use));
            out.insert(
                "current".into(),
                json!(!place.from_slack && place.record_in_use != Some(false)),
            );
            out.insert(
                "entry".into(),
                json!(name.reference.map(|r| r & 0xFFFF_FFFF_FFFF)),
            );
            out.insert("sequence".into(), json!(name.reference.map(|r| r >> 48)));
            out.insert("name".into(), json!(name.name));
            out.insert("name_type".into(), json!(name.kind()));
            out.insert("path".into(), json!(path));
            out.insert("parent_entry".into(), json!(name.parent & 0xFFFF_FFFF_FFFF));
            out.insert("parent_sequence".into(), json!(name.parent >> 48));
            out.insert(
                "parent_matches".into(),
                json!(name.parent & 0xFFFF_FFFF_FFFF == self.entry),
            );
            let time = |t: u64| (t > 0).then(|| filetime_ms(t));
            out.insert("created".into(), json!(time(name.times[0])));
            out.insert("modified".into(), json!(time(name.times[1])));
            out.insert("record_changed".into(), json!(time(name.times[2])));
            out.insert("accessed".into(), json!(time(name.times[3])));
            out.insert("allocated_size".into(), json!(name.allocated));
            out.insert("size".into(), json!(name.size));
            out.insert("attributes".into(), json!(flag_names(name.flags)));
            out.insert("attribute_flags".into(), json!(name.flags));
        }
        Value::Object(out)
    }
}

/// A name from an index: the $FILE_NAME value an entry carries.
struct Name {
    reference: Option<u64>,
    parent: u64,
    times: [u64; 4],
    allocated: u64,
    size: u64,
    flags: u32,
    namespace: u8,
    name: String,
}

impl Name {
    fn kind(&self) -> &'static str {
        match self.namespace {
            0 => "posix",
            1 => "windows",
            2 => "dos",
            _ => "windows_and_dos",
        }
    }
}

/// The $FILE_NAME value at `at`, if one is whole there. `strict` asks
/// that it look like one too, for what is found in slack.
fn file_name(bytes: &[u8], at: usize, strict: bool) -> Option<(Name, usize)> {
    let head = bytes.get(at..at + 0x42)?;
    let u64_at =
        |from: usize| u64::from_le_bytes(head[from..from + 8].try_into().expect("8 bytes"));
    let length = head[0x40] as usize;
    let namespace = head[0x41];
    let raw = bytes.get(at + 0x42..at + 0x42 + 2 * length)?;
    let times = [u64_at(8), u64_at(16), u64_at(24), u64_at(32)];
    let flags = u32::from_le_bytes(head[0x38..0x3C].try_into().expect("4 bytes"));
    if strict {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let sound = length > 0
            && namespace <= 3
            && times.iter().all(|t| (EARLIEST..LATEST).contains(t))
            && (u64_at(0) & 0xFFFF_FFFF_FFFF) < (1 << 40)
            && flags & !0x30FF_FFFF == 0
            && units
                .iter()
                .all(|&u| u >= 0x20 && u != u16::from(b'/') && u != u16::from(b'\\'));
        if !sound {
            return None;
        }
    }
    Some((
        Name {
            reference: None,
            parent: u64_at(0),
            times,
            allocated: u64_at(0x28),
            size: u64_at(0x30),
            flags,
            namespace,
            name: utf16(raw),
        },
        0x42 + 2 * length,
    ))
}

/// The entries of one index node: those in use from `start` to `used`,
/// and what can be found in its slack from `used` to `end`. `base` is where
/// `bytes` starts in the stream offsets are given in.
#[allow(clippy::too_many_arguments)]
fn read_node(
    folder: &Folder,
    bytes: &[u8],
    start: usize,
    used: usize,
    end: usize,
    base: usize,
    location: &'static str,
    record_in_use: Option<bool>,
    seen_slack: &mut HashSet<u64>,
    out: &mut Vec<Value>,
) {
    let place = |at: usize, from_slack: bool| Place {
        location,
        offset: base + at,
        from_slack,
        record_in_use,
    };
    let mut at = start;
    while at + 0x10 <= used {
        let reference = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let length = u16::from_le_bytes([bytes[at + 8], bytes[at + 9]]) as usize;
        let key = u16::from_le_bytes([bytes[at + 10], bytes[at + 11]]) as usize;
        let flags = u32::from_le_bytes(bytes[at + 12..at + 16].try_into().expect("4 bytes"));
        if length < 0x10 || at + length > used {
            break;
        }
        if flags & 2 != 0 {
            // The last entry, which carries no name.
            break;
        }
        if key >= 0x42 {
            if let Some((mut name, _)) = file_name(&bytes[..at + length], at + 0x10, false) {
                name.reference = Some(reference);
                out.push(folder.entry_with(Some((&place(at, false), &name))));
            }
        }
        at += length;
    }
    // Slack: what is left of entries, at every eight bytes.
    let mut at = used.max(start);
    at = (at + 7) & !7;
    while at + 0x42 <= end {
        let Some((mut name, length)) = file_name(&bytes[..end], at, true) else {
            at += 8;
            continue;
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        bytes[at..at + length].hash(&mut hasher);
        let fresh = seen_slack.insert(hasher.finish());
        // What is left of the entry's own header, where it agrees with the
        // name after it, says which record the name was for.
        if at >= 0x10 {
            let header = &bytes[at - 0x10..at];
            let entry_length = u16::from_le_bytes([header[8], header[9]]) as usize;
            let key = u16::from_le_bytes([header[10], header[11]]) as usize;
            if key == length && entry_length >= 0x10 + key && entry_length.is_multiple_of(8) {
                name.reference = Some(u64::from_le_bytes(header[..8].try_into().expect("8 bytes")));
            }
        }
        if fresh {
            out.push(folder.entry_with(Some((&place(at.saturating_sub(0x10), true), &name))));
        }
        at += (length + 7) & !7;
    }
}

fn read_folder(
    folder: &Folder,
    root: &[u8],
    bitmap: &[u8],
    records: &[u8],
    totals: &mut Totals,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen_slack = HashSet::new();
    let u32_at = |bytes: &[u8], at: usize| -> Option<usize> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
    };
    // The root: a header, then a node header at 0x10.
    let record_size = u32_at(root, 8)
        .filter(|s| (512..=65536).contains(s))
        .unwrap_or(4096);
    if let (Some(start), Some(used), Some(allocated)) =
        (u32_at(root, 0x10), u32_at(root, 0x14), u32_at(root, 0x18))
    {
        let end = (0x10 + allocated).min(root.len());
        let used = (0x10 + used).min(end);
        read_node(
            folder,
            root,
            0x10 + start,
            used,
            end,
            0,
            "root",
            None,
            &mut seen_slack,
            &mut out,
        );
    }
    for (number, page) in records.chunks(record_size).enumerate() {
        let in_use = (!bitmap.is_empty()).then(|| {
            bitmap
                .get(number / 8)
                .is_some_and(|byte| byte & (1 << (number % 8)) != 0)
        });
        if page.iter().all(|&b| b == 0) {
            continue;
        }
        if page.len() < NODE + 0x10 || &page[..4] != b"INDX" {
            totals.unreadable += 1;
            continue;
        }
        let mut page = page.to_vec();
        fix_up(&mut page);
        let (Some(start), Some(used), Some(allocated)) = (
            u32_at(&page, NODE),
            u32_at(&page, NODE + 4),
            u32_at(&page, NODE + 8),
        ) else {
            continue;
        };
        let end = (NODE + allocated).min(page.len());
        let used = (NODE + used).min(end);
        read_node(
            folder,
            &page,
            NODE + start,
            used,
            end,
            number * record_size,
            "allocation",
            in_use,
            &mut seen_slack,
            &mut out,
        );
    }
    out
}

/// Puts back the two bytes at the end of each sector of an index record,
/// where the check value is there.
fn fix_up(page: &mut [u8]) {
    let usa = u16::from_le_bytes([page[4], page[5]]) as usize;
    let count = u16::from_le_bytes([page[6], page[7]]) as usize;
    let Some(check) = page.get(usa..usa + 2).map(|b| [b[0], b[1]]) else {
        return;
    };
    for sector in 1..count {
        let (from, to) = (usa + sector * 2, sector * 512 - 2);
        if from + 2 > page.len() || to + 2 > page.len() {
            break;
        }
        if page[to..to + 2] == check {
            let saved = [page[from], page[from + 1]];
            page[to..to + 2].copy_from_slice(&saved);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 133_000_000_000_000_000; // 2022

    fn file_name_value(parent: u64, name: &str, namespace: u8, size: u64) -> Vec<u8> {
        let mut v = vec![0u8; 0x42];
        v[..8].copy_from_slice(&parent.to_le_bytes());
        for (i, t) in [T, T + 1, T + 2, T + 3].iter().enumerate() {
            v[8 + 8 * i..16 + 8 * i].copy_from_slice(&t.to_le_bytes());
        }
        v[0x28..0x30].copy_from_slice(&(size + 4096).to_le_bytes());
        v[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        v[0x38..0x3C].copy_from_slice(&0x20u32.to_le_bytes());
        v[0x40] = name.encode_utf16().count() as u8;
        v[0x41] = namespace;
        v.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    fn index_entry(reference: u64, key: &[u8]) -> Vec<u8> {
        let length = (0x10 + key.len() + 7) & !7;
        let mut e = vec![0u8; length];
        e[..8].copy_from_slice(&reference.to_le_bytes());
        e[8..10].copy_from_slice(&(length as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        e[16..16 + key.len()].copy_from_slice(key);
        e
    }

    fn last() -> Vec<u8> {
        let mut e = vec![0u8; 0x10];
        e[8] = 0x10;
        e[12] = 2;
        e
    }

    /// An index node's entries, from `start`: those in use, then slack.
    fn node(entries: &[Vec<u8>], slack: &[u8]) -> (Vec<u8>, usize) {
        let mut body = entries.concat();
        body.extend(last());
        let used = body.len();
        body.extend(slack);
        (body, used)
    }

    fn root_value(entries: &[Vec<u8>]) -> Vec<u8> {
        let (body, used) = node(entries, &[]);
        let mut r = vec![0u8; 0x20];
        r[..4].copy_from_slice(&0x30u32.to_le_bytes());
        r[8..12].copy_from_slice(&4096u32.to_le_bytes());
        r[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
        r[0x14..0x18].copy_from_slice(&((0x10 + used) as u32).to_le_bytes());
        r[0x18..0x1C].copy_from_slice(&((0x10 + body.len()) as u32).to_le_bytes());
        r.extend(body);
        r
    }

    /// A 4 KiB index record with its sector ends swapped out as stored.
    fn index_record(entries: &[Vec<u8>], slack: &[u8]) -> Vec<u8> {
        let (body, used) = node(entries, slack);
        let mut page = vec![0u8; 4096];
        page[..4].copy_from_slice(b"INDX");
        page[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        page[6..8].copy_from_slice(&9u16.to_le_bytes());
        let start = 0x40;
        page[NODE..NODE + 4].copy_from_slice(&((start - NODE) as u32).to_le_bytes());
        page[NODE + 4..NODE + 8].copy_from_slice(&((start + used - NODE) as u32).to_le_bytes());
        page[NODE + 8..NODE + 12].copy_from_slice(&((4096 - NODE) as u32).to_le_bytes());
        page[start..start + body.len()].copy_from_slice(&body);
        // Sector ends: keep the real bytes in the array, put the check
        // value in their place.
        page[0x28..0x2A].copy_from_slice(&[0xAB, 0xCD]);
        for sector in 1..9 {
            let to = sector * 512 - 2;
            let from = 0x28 + sector * 2;
            page[from] = page[to];
            page[from + 1] = page[to + 1];
            page[to..to + 2].copy_from_slice(&[0xAB, 0xCD]);
        }
        page
    }

    fn block(
        entry: u64,
        parent: u64,
        name: &str,
        root: &[u8],
        bitmap: &[u8],
        records: &[u8],
        note: &str,
    ) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length = HEADER + name.len() + root.len() + bitmap.len() + records.len() + note.len();
        let mut b = BLOCK.to_vec();
        b.extend((length as u64).to_le_bytes());
        b.extend(entry.to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.extend(((name.len() / 2) as u16).to_le_bytes());
        b.extend(parent.to_le_bytes());
        b.extend((root.len() as u32).to_le_bytes());
        b.extend((bitmap.len() as u32).to_le_bytes());
        b.extend((records.len() as u64).to_le_bytes());
        b.extend((note.len() as u32).to_le_bytes());
        b.extend(name);
        b.extend(root);
        b.extend(bitmap);
        b.extend(records);
        b.extend(note.as_bytes());
        b
    }

    fn parse(bytes: Vec<u8>) -> (Vec<Value>, Value) {
        let mut entries = Vec::new();
        let summary = NtfsIndexes
            .parse_each(&[SourceFile::from_bytes(r"C:\$I30", bytes)], &mut |e| {
                entries.push(e);
                Ok(())
            })
            .unwrap();
        (entries, summary)
    }

    #[test]
    fn names_in_use_in_slack_and_in_records_out_of_use_are_told_apart() {
        let users = 40u64;
        let docs = 41u64;
        let r = |entry: u64| entry | (3 << 48);
        // Users, at the root, holds Docs in its root.
        let users_root = root_value(&[index_entry(r(docs), &file_name_value(users, "Docs", 1, 0))]);
        // Docs has two index records: the first in use, holding a.txt, with
        // a deleted b.txt in its slack (its header too); the second out of
        // use, holding old.txt.
        let a = index_entry(r(100), &file_name_value(docs, "a.txt", 1, 10));
        let gone = index_entry(r(101), &file_name_value(docs, "b.txt", 1, 20));
        let mut slack = vec![0u8; 0];
        slack.extend(&gone);
        // The same name again: given once.
        slack.extend(&gone);
        let first = index_record(&[a], &slack);
        let second = index_record(
            &[index_entry(
                r(102),
                &file_name_value(docs, "old.txt", 1, 30),
            )],
            &[],
        );
        let docs_root = root_value(&[]);
        let mut bytes = MAGIC.to_vec();
        bytes.extend(block(
            ROOT,
            ROOT,
            ".",
            &root_value(&[index_entry(r(users), &file_name_value(ROOT, "Users", 1, 0))]),
            &[],
            &[],
            "",
        ));
        bytes.extend(block(users, ROOT, "Users", &users_root, &[], &[], ""));
        bytes.extend(block(
            docs,
            users,
            "Docs",
            &docs_root,
            &[0b01],
            &[first, second].concat(),
            "",
        ));
        let (entries, summary) = parse(bytes);
        let by = |name: &str| {
            entries
                .iter()
                .find(|e| e["name"] == name)
                .unwrap_or_else(|| panic!("{name}"))
        };
        let a = by("a.txt");
        assert_eq!(a["path"], r"C:\Users\Docs\a.txt");
        assert_eq!(a["directory"], r"C:\Users\Docs");
        assert_eq!(a["current"], true);
        assert_eq!(a["location"], "allocation");
        assert_eq!(a["entry"], 100);
        assert_eq!(a["sequence"], 3);
        assert_eq!(a["size"], 10);
        assert_eq!(a["parent_matches"], true);
        assert_eq!(a["created"], filetime_ms(T));
        assert_eq!(a["attributes"], "archive");
        let b = by("b.txt");
        assert_eq!(b["from_slack"], true);
        assert_eq!(b["current"], false);
        assert_eq!(
            b["entry"], 101,
            "the header left in slack agrees, so it is given"
        );
        assert_eq!(entries.iter().filter(|e| e["name"] == "b.txt").count(), 1);
        let old = by("old.txt");
        assert_eq!(old["record_in_use"], false);
        assert_eq!(old["current"], false);
        assert_eq!(old["from_slack"], false);
        assert_eq!(old["offset"], 4096 + 0x40);
        assert_eq!(by("Docs")["location"], "root");
        assert_eq!(by("Docs")["path"], r"C:\Users\Docs");
        assert_eq!(by("Users")["path"], r"C:\Users");
        assert_eq!(summary["names_current"], 3);
        assert_eq!(summary["names_from_slack"], 1);
        assert_eq!(summary["names_in_records_out_of_use"], 1);
    }

    #[test]
    fn what_is_not_a_name_in_slack_is_passed_over() {
        // Slack of noise and a name with times that cannot be a file's.
        let mut bad = file_name_value(5, "zzz", 1, 0);
        bad[8..16].copy_from_slice(&1u64.to_le_bytes());
        let mut slack = vec![0x41u8; 200];
        slack.extend(index_entry(5, &bad));
        let page = index_record(&[], &slack);
        let mut bytes = MAGIC.to_vec();
        bytes.extend(block(ROOT, ROOT, ".", &root_value(&[]), &[1], &page, ""));
        let (entries, _) = parse(bytes);
        assert!(entries.is_empty(), "{entries:?}");
    }

    #[test]
    fn a_folder_that_could_not_be_read_is_given_with_why() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(block(
            ROOT,
            ROOT,
            ".",
            &[],
            &[],
            &[],
            "its index records cannot be read: x",
        ));
        let (entries, summary) = parse(bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["directory"], r"C:\");
        assert!(entries[0]["note"]
            .as_str()
            .unwrap()
            .contains("cannot be read"));
        assert_eq!(summary["folders_not_wholly_read"], 1);
        // Something that is not a collection of indexes is refused.
        assert!(NtfsIndexes
            .parse(&[SourceFile::from_bytes("x", b"not this".to_vec())])
            .is_err());
    }

    #[test]
    fn a_folder_whose_parent_is_not_known_says_so() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(block(
            77,
            66,
            "lost",
            &root_value(&[index_entry(9, &file_name_value(77, "f", 1, 1))]),
            &[],
            &[],
            "",
        ));
        let (entries, _) = parse(bytes);
        assert_eq!(entries[0]["path"], r"C:\[unknown folder 66]\lost\f");
    }
}
