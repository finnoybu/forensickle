//! The unified log: what macOS and the programs on it logged.
//!
//! Every program on a Mac logs through one system. What it logs is not
//! kept as text. A record holds a reference to the message's wording,
//! which stays in the program that logged it, and the values to put in
//! it. So the log is read from four kinds of file together:
//!
//!   `*.tracev3`    the records, in `/private/var/db/diagnostics` under
//!                  `Persist`, `Special`, `Signpost` and `HighVolume`
//!   `uuidtext/XX/…` the wordings of one program or library, named by
//!                  its identifier
//!   `uuidtext/dsc/…` the wordings of the libraries macOS shares among
//!                  all programs
//!   `*.timesync`   what turns a count of ticks since the machine
//!                  started into a time
//!
//! A trace file is a run of chunks, each a tag, a subtag and a length
//! (all little-endian) and padded to eight bytes: a header (0x1000)
//! with the start it was written in; then catalogs (0x600b), each
//! naming the processes that logged in the chunk sets after it; and
//! chunk sets (0x600d), each compressed and holding chunks of its own.
//! Of those a firehose chunk (0x6001) is the records of one process.
//!
//! A chunk set is compressed with LZ4 (`bv41`) on older versions of
//! macOS and with LZBITMAP (`ZBM`) on current ones. Both are decoded
//! here, so the log is parsed on any machine.
//!
//! One entry for each record. Entry fields:
//!   source             the trace file
//!   store              the folder it is in: `Persist`, `Special`, ...
//!   time               when it was logged, UTC epoch ms
//!   mach_time          the same as the record has it: ticks since the
//!                      machine started
//!   boot_uuid          which start of the machine those are counted in
//!   event_type         `log`, `activity`, `signpost`, `state`, `trace`
//!                      or `loss`
//!   level              for a log: `Default`, `Info`, `Debug`, `Error`
//!                      or `Fault`; for a signpost: `event`, `begin`
//!                      or `end`
//!   pid, user_id       the process, and the user it ran as
//!   process            the program's path
//!   process_uuid       the program's identifier
//!   sender             the program or library the message is from
//!   sender_uuid        its identifier
//!   subsystem, category   what the program filed it under
//!   thread_id          the thread
//!   activity_id        the activity it was logged within, or for an
//!                      activity its own number
//!   parent_activity_id for an activity, the one it was begun within
//!   signpost_id        for a signpost, what pairs a begin with its end
//!   signpost_name      for a signpost, the name the program gave it
//!   signpost_scope     for a signpost, `process`, `system` or `thread`:
//!                      what its number is unique within
//!   message            the wording with its values put in, as the
//!                      system's own `log show` writes it: a value the
//!                      system did not keep reads `<private>`, one hidden
//!                      behind a hash `<mask.hash: '...'>`, and a value
//!                      of a kind a program names for itself (a DNS
//!                      record type, a TCP state, an Open Directory
//!                      error, an address) is given as the word for it
//!                      where the kind is known, else as its number
//!   format             the wording as written
//!   state              for a state record, what the program gave: its
//!                      `kind` (`plist`, `protobuf` or `custom`); the
//!                      `values`, where it is a property list; and
//!                      where it is not, the `data` as base64 with the
//!                      `decoder_library` and `decoder_type` the program
//!                      named to read it. The message is its title
//!   error              why a file, or a record's wording, could not
//!                      be read

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, PoisonError};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::{Apart, ParseError, Parser, PartWorker, ReadSeek, SourceFile};

pub struct UnifiedLog;

const FIELDS: [&str; 26] = [
    "source",
    "store",
    "time",
    "mach_time",
    "boot_uuid",
    "event_type",
    "level",
    "pid",
    "user_id",
    "process",
    "process_uuid",
    "sender",
    "sender_uuid",
    "subsystem",
    "category",
    "thread_id",
    "activity_id",
    "message",
    "format",
    "state",
    "error",
    "signpost_id",
    "parent_activity_id",
    "time_to_live_days",
    "signpost_name",
    "signpost_scope",
];

/// The most a chunk set is let grow to when it is decoded.
const LARGEST_SET: usize = 64 * 1024 * 1024;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// The text up to the first zero byte at or after a place.
fn text_at(bytes: &[u8], at: usize) -> Option<String> {
    let rest = bytes.get(at..)?;
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Sixteen bytes as an identifier is written: `0A1B...-...`.
fn uuid_text(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    if hex.len() != 32 {
        return hex;
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// An identifier as a file is named by it: its digits alone.
fn bare(uuid: &str) -> String {
    uuid.chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// The chunks of a run of them: each one's tag and what it holds.
fn chunks(bytes: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let tag = u32_at(bytes, at)?;
        let length = u64_at(bytes, at + 8)? as usize;
        let start = at + 16;
        let end = start.checked_add(length)?.min(bytes.len());
        let body = bytes.get(start..end)?;
        // A chunk of no tag and no length is the padding at the end.
        if tag == 0 && length == 0 {
            return None;
        }
        at = (start + length + 7) & !7;
        Some((tag, body))
    })
}

/// One block of LZ4, decoded.
pub(crate) fn lz4(block: &[u8], size: usize) -> Option<Vec<u8>> {
    if size > LARGEST_SET {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut at = 0usize;
    let more = |at: &mut usize, length: &mut usize| -> Option<()> {
        loop {
            let byte = *block.get(*at)?;
            *at += 1;
            *length += byte as usize;
            if byte != 255 {
                return Some(());
            }
        }
    };
    while at < block.len() {
        let token = block[at];
        at += 1;
        let mut literal = (token >> 4) as usize;
        if literal == 15 {
            more(&mut at, &mut literal)?;
        }
        out.extend_from_slice(block.get(at..at.checked_add(literal)?)?);
        at += literal;
        if at >= block.len() {
            break;
        }
        let back = u16_at(block, at)? as usize;
        at += 2;
        let mut length = (token & 15) as usize;
        if length == 15 {
            more(&mut at, &mut length)?;
        }
        length += 4;
        if back == 0 || back > out.len() || out.len() + length > LARGEST_SET {
            return None;
        }
        let from = out.len() - back;
        for index in 0..length {
            out.push(out[from + index]);
        }
    }
    Some(out)
}

/// What a chunk set holds, decoded.
fn decoded(set: &[u8]) -> Result<Vec<u8>, String> {
    match set.get(..4) {
        Some(b"bv41") => {
            let size = u32_at(set, 4).ok_or("a chunk set is cut short")? as usize;
            let packed = u32_at(set, 8).ok_or("a chunk set is cut short")? as usize;
            let block = set.get(12..12 + packed).ok_or("a chunk set is cut short")?;
            lz4(block, size).ok_or_else(|| "a chunk set's LZ4 could not be decoded".to_string())
        }
        Some(b"bv4-") => {
            let size = u32_at(set, 4).ok_or("a chunk set is cut short")? as usize;
            Ok(set
                .get(8..8 + size)
                .ok_or("a chunk set is cut short")?
                .to_vec())
        }
        Some(magic) if magic.starts_with(b"ZBM") => {
            forensickle_core::lzbitmap::decode(set, LARGEST_SET)
                .ok_or_else(|| "a chunk set's LZBITMAP could not be decoded".to_string())
        }
        _ => Err("a chunk set is compressed in a way that is not known".to_string()),
    }
}

/// A process as a catalog names it.
#[derive(Default, Clone)]
struct Process {
    pid: u32,
    euid: u32,
    main_uuid: Option<String>,
    dsc_uuid: Option<String>,
    /// The images loaded in it: where each is loaded, its size and its
    /// identifier.
    images: Vec<(u64, u64, String)>,
    /// What it files messages under, by number.
    subsystems: HashMap<u16, (String, String)>,
}

/// The processes of a catalog, by the two numbers a firehose chunk
/// names its process with.
fn catalog(body: &[u8]) -> Option<HashMap<(u64, u32), Process>> {
    let strings_at = u16_at(body, 0)? as usize;
    let processes_at = u16_at(body, 2)? as usize;
    let count = u16_at(body, 4)? as usize;
    const BASE: usize = 24;
    let uuids: Vec<String> = body
        .get(BASE..BASE + strings_at)?
        .chunks_exact(16)
        .map(|raw| bare(&uuid_text(raw)))
        .collect();
    let strings = body.get(BASE + strings_at..BASE + processes_at)?;
    let named = |index: u16| uuids.get(index as usize).cloned();
    let mut at = BASE + processes_at;
    let mut out = HashMap::new();
    for _ in 0..count {
        let main = u16_at(body, at + 4)?;
        let dsc = u16_at(body, at + 6)?;
        let first = u64_at(body, at + 8)?;
        let second = u32_at(body, at + 16)?;
        let mut process = Process {
            pid: u32_at(body, at + 20)?,
            euid: u32_at(body, at + 24)?,
            main_uuid: named(main),
            dsc_uuid: named(dsc),
            ..Process::default()
        };
        let images = u32_at(body, at + 32)? as usize;
        at += 40;
        for _ in 0..images {
            let size = u32_at(body, at)? as u64;
            let index = u16_at(body, at + 8)?;
            let mut load = [0u8; 8];
            load[..6].copy_from_slice(body.get(at + 10..at + 16)?);
            if let Some(uuid) = named(index) {
                process.images.push((u64::from_le_bytes(load), size, uuid));
            }
            at += 16;
        }
        let subsystems = u32_at(body, at)? as usize;
        at += 8;
        for _ in 0..subsystems {
            let id = u16_at(body, at)?;
            let subsystem = text_at(strings, u16_at(body, at + 2)? as usize)?;
            let category = text_at(strings, u16_at(body, at + 4)? as usize)?;
            process.subsystems.insert(id, (subsystem, category));
            at += 6;
        }
        at = (at + 7) & !7;
        out.insert((first, second), process);
    }
    Some(out)
}

/// The wordings of one program or library.
struct UuidText {
    bytes: Vec<u8>,
    /// Each run of wordings: where it starts as records count it, its
    /// length, and where it is in the file.
    ranges: Vec<(u32, u32, usize)>,
    image: Option<String>,
}

impl UuidText {
    fn read(bytes: Vec<u8>) -> Option<Self> {
        if u32_at(&bytes, 0)? != 0x6677_8899 {
            return None;
        }
        let count = u32_at(&bytes, 12)? as usize;
        let mut at = 16usize.checked_add(count.checked_mul(8)?)?;
        let mut ranges = Vec::with_capacity(count.min(4096));
        for index in 0..count {
            let start = u32_at(&bytes, 16 + index * 8)?;
            let size = u32_at(&bytes, 20 + index * 8)?;
            ranges.push((start, size, at));
            at = at.checked_add(size as usize)?;
        }
        let image = text_at(&bytes, at);
        Some(UuidText {
            bytes,
            ranges,
            image,
        })
    }

    fn wording(&self, offset: u64) -> Option<String> {
        let (start, _, at) = self.ranges.iter().find(|(start, size, _)| {
            offset >= *start as u64 && offset < *start as u64 + *size as u64
        })?;
        text_at(&self.bytes, at + (offset - *start as u64) as usize)
    }
}

/// The wordings of the libraries shared among all programs.
struct SharedStrings<'a> {
    file: Box<dyn ReadSeek + 'a>,
    /// Each run: where it starts as records count it, where it is in
    /// the file, its length, and which library it is of.
    ranges: Vec<(u64, u64, u64, usize)>,
    /// Each library: its identifier, where its path is in the file,
    /// and where its code is as records count it, with its length.
    libraries: Vec<(String, u64, u64, u64)>,
    paths: HashMap<usize, Option<String>>,
}

impl<'a> SharedStrings<'a> {
    fn read(mut file: Box<dyn ReadSeek + 'a>) -> Option<Self> {
        let mut head = [0u8; 16];
        file.seek(SeekFrom::Start(0)).ok()?;
        file.read_exact(&mut head).ok()?;
        if &head[..4] != b"hcsd" {
            return None;
        }
        let major = u16_at(&head, 4)?;
        let range_count = u32_at(&head, 8)? as usize;
        let uuid_count = u32_at(&head, 12)? as usize;
        let (range_size, uuid_size) = if major == 1 { (16, 28) } else { (24, 32) };
        if range_count > 4_000_000 || uuid_count > 1_000_000 {
            return None;
        }
        let mut table = vec![0u8; range_count * range_size + uuid_count * uuid_size];
        file.read_exact(&mut table).ok()?;
        let mut ranges = Vec::with_capacity(range_count);
        for index in 0..range_count {
            let at = index * range_size;
            ranges.push(if major == 1 {
                (
                    u32_at(&table, at + 4)? as u64,
                    u32_at(&table, at + 8)? as u64,
                    u32_at(&table, at + 12)? as u64,
                    u32_at(&table, at)? as usize,
                )
            } else {
                (
                    u64_at(&table, at)?,
                    u32_at(&table, at + 8)? as u64,
                    u32_at(&table, at + 12)? as u64,
                    u64_at(&table, at + 16)? as usize,
                )
            });
        }
        let mut libraries = Vec::with_capacity(uuid_count);
        for index in 0..uuid_count {
            let at = range_count * range_size + index * uuid_size;
            let (uuid_at, path_at) = if major == 1 { (8, 24) } else { (12, 28) };
            let (code_at, code_size) = if major == 1 {
                (u32_at(&table, at)? as u64, u32_at(&table, at + 4)? as u64)
            } else {
                (u64_at(&table, at)?, u32_at(&table, at + 8)? as u64)
            };
            libraries.push((
                bare(&uuid_text(table.get(at + uuid_at..at + uuid_at + 16)?)),
                u32_at(&table, at + path_at)? as u64,
                code_at,
                code_size,
            ));
        }
        Some(SharedStrings {
            file,
            ranges,
            libraries,
            paths: HashMap::new(),
        })
    }

    /// The text at a place in the file, up to its zero byte.
    fn text(&mut self, at: u64) -> Option<String> {
        let mut out = Vec::new();
        self.file.seek(SeekFrom::Start(at)).ok()?;
        let mut piece = [0u8; 512];
        // No wording is longer than this.
        while out.len() < 256 * 1024 {
            let read = self.file.read(&mut piece).ok()?;
            if read == 0 {
                break;
            }
            match piece[..read].iter().position(|b| *b == 0) {
                Some(end) => {
                    out.extend_from_slice(&piece[..end]);
                    break;
                }
                None => out.extend_from_slice(&piece[..read]),
            }
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }

    /// The wording at an offset, and which library it is of.
    fn wording(&mut self, offset: u64) -> Option<(String, usize)> {
        let (start, at, _, library) = *self
            .ranges
            .iter()
            .find(|(start, _, size, _)| offset >= *start && offset < start + size)?;
        Some((self.text(at + (offset - start))?, library))
    }

    fn library(&mut self, index: usize) -> (Option<String>, Option<String>) {
        let Some((uuid, path_at, _, _)) = self.libraries.get(index).cloned() else {
            return (None, None);
        };
        if !self.paths.contains_key(&index) {
            let path = self.text(path_at);
            self.paths.insert(index, path);
        }
        (self.paths[&index].clone(), Some(uuid))
    }

    /// The library whose code a place is in.
    fn library_at(&mut self, place: u64) -> (Option<String>, Option<String>) {
        let found = self
            .libraries
            .iter()
            .position(|(_, _, at, size)| place >= *at && place < at + size);
        match found {
            Some(index) => self.library(index),
            None => (None, None),
        }
    }

    /// The path of the library with an identifier.
    fn library_named(&mut self, uuid: &str) -> Option<String> {
        let index = self.libraries.iter().position(|(own, ..)| own == uuid)?;
        self.library(index).0
    }
}

/// A wording found, with what it is from.
#[derive(Clone, Default)]
struct Wording {
    format: Option<String>,
    sender: Option<String>,
    sender_uuid: Option<String>,
    error: Option<String>,
}

/// Where a record's wordings are kept: in a program's or a library's own
/// file of strings, named by its identifier, or in the shared file.
enum Place {
    Text(String),
    Shared,
    /// An image the record points into that the process did not list.
    Unlisted,
    Unknown,
}

/// The files wordings are in. The programs' own are held once for every
/// thread, since together they are hundreds of megabytes.
#[derive(Default)]
struct Files<'a> {
    text_files: HashMap<String, &'a SourceFile>,
    shared_files: HashMap<String, &'a SourceFile>,
    texts: Mutex<HashMap<String, Arc<Option<UuidText>>>>,
}

impl Files<'_> {
    fn text(&self, uuid: &str) -> Arc<Option<UuidText>> {
        let mut texts = self.texts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(text) = texts.get(uuid) {
            return text.clone();
        }
        let read = self
            .text_files
            .get(uuid)
            .and_then(|source| bytes_of(source).ok())
            .and_then(UuidText::read);
        let read = Arc::new(read);
        texts.insert(uuid.to_string(), read.clone());
        read
    }
}

/// What one thread has found in the files of wordings so far.
struct Strings<'a> {
    files: &'a Files<'a>,
    texts: HashMap<String, Arc<Option<UuidText>>>,
    shared: HashMap<String, Option<SharedStrings<'a>>>,
    found: HashMap<(String, u64, bool), Wording>,
}

impl<'a> Strings<'a> {
    fn text(&mut self, uuid: &str) -> Option<&UuidText> {
        if !self.texts.contains_key(uuid) {
            self.texts.insert(uuid.to_string(), self.files.text(uuid));
        }
        self.texts.get(uuid)?.as_ref().as_ref()
    }

    fn image(&mut self, uuid: &str) -> Option<String> {
        self.text(uuid)?.image.clone()
    }

    /// The wording at an offset of a program's or a library's own file.
    fn in_text(&mut self, uuid: &str, offset: u64) -> Wording {
        let key = (uuid.to_string(), offset, false);
        if let Some(found) = self.found.get(&key) {
            return found.clone();
        }
        let mut out = Wording {
            sender_uuid: Some(uuid.to_string()),
            ..Wording::default()
        };
        match self.text(uuid) {
            // The collector takes every file of wordings there is, so one
            // that is not here is most often gone from the Mac: left
            // behind by a program or a version of macOS since removed.
            None => {
                out.error = Some(format!(
                    "the file of wordings {uuid} is not among those collected: it is gone from the Mac, or could not be read"
                ))
            }
            Some(text) => {
                out.sender = text.image.clone();
                out.format = text.wording(offset);
                if out.format.is_none() {
                    out.error = Some("the wording is not in its file".to_string());
                }
            }
        }
        self.found.insert(key, out.clone());
        out
    }

    fn shared(&mut self, uuid: &str) -> Option<&mut SharedStrings<'a>> {
        if !self.shared.contains_key(uuid) {
            let read = self
                .files
                .shared_files
                .get(uuid)
                .and_then(|source| source.open().ok())
                .and_then(SharedStrings::read);
            self.shared.insert(uuid.to_string(), read);
        }
        self.shared.get_mut(uuid).and_then(Option::as_mut)
    }

    /// The shared library whose code a place is in: its path and its
    /// identifier.
    fn shared_at(&mut self, uuid: &str, place: u64) -> (Option<String>, Option<String>) {
        match self.shared(uuid) {
            Some(shared) => shared.library_at(place),
            None => (None, None),
        }
    }

    /// The wording at an offset of the shared libraries' file.
    fn in_shared(&mut self, uuid: &str, offset: u64) -> Wording {
        let key = (uuid.to_string(), offset, true);
        if let Some(found) = self.found.get(&key) {
            return found.clone();
        }
        if !self.shared.contains_key(uuid) {
            let read = self
                .files
                .shared_files
                .get(uuid)
                .and_then(|source| source.open().ok())
                .and_then(SharedStrings::read);
            self.shared.insert(uuid.to_string(), read);
        }
        let mut out = Wording::default();
        match self.shared.get_mut(uuid).and_then(Option::as_mut) {
            None => {
                out.error = Some(format!(
                    "the shared file of wordings {uuid} is not among those collected: it is gone from the Mac, or could not be read"
                ))
            }
            Some(shared) => match shared.wording(offset) {
                Some((format, library)) => {
                    out.format = Some(format);
                    (out.sender, out.sender_uuid) = shared.library(library);
                }
                None => out.error = Some("the wording is not in the shared file".to_string()),
            },
        }
        self.found.insert(key, out.clone());
        out
    }
}

/// What turns ticks since a start of the machine into a time.
#[derive(Default)]
struct Clock {
    /// For each start: the ratio of a tick to a nanosecond, when the
    /// machine started, and the moments at which both counts are known.
    boots: HashMap<String, (u64, u64, i64, Vec<(u64, i64)>)>,
}

impl Clock {
    fn add(&mut self, bytes: &[u8]) {
        let mut at = 0usize;
        let mut boot: Option<String> = None;
        while at + 8 <= bytes.len() {
            let size = u16_at(bytes, at + 2).unwrap_or(0) as usize;
            if u16_at(bytes, at) == Some(0xbbb0) && size >= 48 {
                let Some(raw) = bytes.get(at + 8..at + 24) else {
                    break;
                };
                let uuid = bare(&uuid_text(raw));
                let numerator = u32_at(bytes, at + 24).unwrap_or(1) as u64;
                let denominator = u32_at(bytes, at + 28).unwrap_or(1) as u64;
                let started = u64_at(bytes, at + 32).unwrap_or(0) as i64;
                self.boots.entry(uuid.clone()).or_insert((
                    numerator.max(1),
                    denominator.max(1),
                    started,
                    Vec::new(),
                ));
                boot = Some(uuid);
                at += size;
            } else if u32_at(bytes, at) == Some(0x0020_7354) {
                let size = 32;
                let ticks = u64_at(bytes, at + 8);
                let wall = u64_at(bytes, at + 16);
                if let (Some(boot), Some(ticks), Some(wall)) = (&boot, ticks, wall) {
                    if let Some(entry) = self.boots.get_mut(boot) {
                        entry.3.push((ticks, wall as i64));
                    }
                }
                at += size;
            } else {
                break;
            }
        }
    }

    fn sort(&mut self) {
        for entry in self.boots.values_mut() {
            entry.3.sort_unstable();
        }
    }

    /// The time of a count of ticks in one start, UTC epoch ms.
    fn time(&self, boot: &str, ticks: u64) -> Option<i64> {
        let (numerator, denominator, started, points) = self.boots.get(boot)?;
        let after = points.partition_point(|(at, _)| *at <= ticks);
        let (from, wall) = match after.checked_sub(1).and_then(|index| points.get(index)) {
            Some((at, wall)) => (*at, *wall),
            None => (0, *started),
        };
        let nanos = (ticks - from) as u128 * *numerator as u128 / *denominator as u128;
        Some(((wall as i128 + nanos as i128) / 1_000_000) as i64)
    }
}

/// One value a record carries for its wording.
pub(crate) enum Item {
    /// A number, as its bytes.
    Number(Vec<u8>),
    Text(String),
    Bytes(Vec<u8>),
    /// A value the system did not keep.
    Private,
    /// A text or an object there was none of.
    Absent,
    /// A precision given by the record and not by the wording.
    Precision(usize),
}

/// The values of a record: its list of them, with the texts after it.
fn items(data: &[u8], private: &[u8], private_base: usize) -> Vec<Item> {
    let Some(count) = data.get(1).copied() else {
        return Vec::new();
    };
    let mut heads = Vec::new();
    let mut at = 2usize;
    for _ in 0..count {
        let (Some(kind), Some(size)) = (data.get(at).copied(), data.get(at + 1).copied()) else {
            break;
        };
        let Some(body) = data.get(at + 2..at + 2 + size as usize) else {
            break;
        };
        heads.push((kind, body));
        at += 2 + size as usize;
    }
    let texts = data.get(at..).unwrap_or_default();
    heads
        .into_iter()
        .map(|(kind, body)| {
            // A value the system cut short says so in the top bit of its
            // length; the rest is the length of what is kept.
            let cut = std::cell::Cell::new(false);
            let slice = |from: &[u8], base: usize| -> Option<Vec<u8>> {
                let offset = (u16_at(body, 0)? as usize).checked_sub(base)?;
                let size = u16_at(body, 2)? as usize;
                match from.get(offset..offset + size) {
                    Some(kept) => Some(kept.to_vec()),
                    None if size & 0x8000 != 0 => {
                        cut.set(true);
                        Some(from.get(offset..offset + (size & 0x7fff))?.to_vec())
                    }
                    None => None,
                }
            };
            // A text that was cut is marked at its end, as the system
            // marks it when it shows one.
            let text = |bytes: Vec<u8>| {
                let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
                let mut text = String::from_utf8_lossy(&bytes[..end]).into_owned();
                if cut.get() {
                    text.push_str("<\u{2026}>");
                }
                text
            };
            match kind {
                0x00 | 0x02 => Item::Number(body.to_vec()),
                0x10 | 0x12 => {
                    let mut raw = [0u8; 8];
                    let length = body.len().min(8);
                    raw[..length].copy_from_slice(&body[..length]);
                    Item::Precision(u64::from_le_bytes(raw) as usize)
                }
                // No length at all is no text; an empty one has its end.
                0x20 | 0x22 | 0x40 | 0x42 if u16_at(body, 2) == Some(0) => Item::Absent,
                0x20 | 0x22 | 0x40 | 0x42 => match slice(texts, 0) {
                    Some(bytes) => Item::Text(text(bytes)),
                    None => Item::Private,
                },
                0x30 | 0x32 | 0xf2 => match slice(texts, 0) {
                    Some(bytes) => Item::Bytes(bytes),
                    None => Item::Private,
                },
                0x21 | 0x25 | 0x41 | 0x45 | 0x81 | 0x85 => match slice(private, private_base) {
                    Some(bytes) if !bytes.is_empty() => Item::Text(text(bytes)),
                    _ => Item::Private,
                },
                0x31 | 0x35 => match slice(private, private_base) {
                    Some(bytes) if !bytes.is_empty() => Item::Bytes(bytes),
                    _ => Item::Private,
                },
                _ => Item::Private,
            }
        })
        .collect()
}

/// The kind a wording names for a value, of the kinds a program names
/// for itself: `mdns:rrtype` in `public, mdns:rrtype`.
fn named_kind(kind: &str) -> Option<&str> {
    kind.split(',')
        .map(str::trim)
        .find(|part| part.contains(':') && !part.starts_with("signpost."))
}

/// A number of a kind a program names for itself, as the system writes
/// it: a word for what the number means, where the kind is known.
fn typed_number(kind: &str, raw: &[u8]) -> Option<String> {
    // What is hidden behind a hash is the hash, whatever its kind.
    if kind.contains("mask.hash") {
        return None;
    }
    let name = named_kind(kind)?;
    let value = number(raw, false);
    let signed = number(raw, true);
    let word = match name {
        "mdns:addrmv" => match value {
            0 => "rmv",
            _ => "add",
        }
        .to_string(),
        "mdns:yesno" => if value == 0 { "no" } else { "yes" }.to_string(),
        "mdns:acceptable" => if value == 0 {
            "unacceptable"
        } else {
            "acceptable"
        }
        .to_string(),
        "mdns:rrtype" => dns_type(value),
        "mdns:protocol" => match value {
            1 => "UDP".to_string(),
            2 => "TCP".to_string(),
            4 => "HTTPS".to_string(),
            other => other.to_string(),
        },
        "mdns:nreason" => match value {
            1 => "no-data".to_string(),
            2 => "nxdomain".to_string(),
            3 => "query-suppressed".to_string(),
            4 => "no-dns-service".to_string(),
            other => other.to_string(),
        },
        // A DNS header's id and flags, or its four counts, where the
        // program logged them as one number: the first field highest.
        "mdns:dns.idflags" => {
            let (id, flags) = ((value >> 16) as u16, value as u16);
            format!(
                "id: 0x{id:04X} ({id}), flags: 0x{flags:04X} ({})",
                dns_flags(flags)
            )
        }
        "mdns:dns.counts" => format!(
            "{}/{}/{}/{}",
            (value >> 48) as u16,
            (value >> 32) as u16,
            (value >> 16) as u16,
            value as u16
        ),
        "mdns:gaiopts" => {
            let names: Vec<&str> = [(0x4, "in-app-browser"), (0x8, "use-failover")]
                .iter()
                .filter(|(bit, _)| value & bit != 0)
                .map(|(_, name)| *name)
                .collect();
            format!("0x{value:X} {{{}}}", names.join(", "))
        }
        "network:tcp_state" => match value {
            0 => "CLOSED",
            1 => "LISTEN",
            2 => "SYN_SENT",
            3 => "SYN_RECEIVED",
            4 => "ESTABLISHED",
            5 => "CLOSE_WAIT",
            6 => "FIN_WAIT_1",
            7 => "CLOSING",
            8 => "LAST_ACK",
            9 => "FIN_WAIT_2",
            10 => "TIME_WAIT",
            _ => return Some(value.to_string()),
        }
        .to_string(),
        "network:tcp_flags" => {
            let letters: String = [
                (0x01, 'F'),
                (0x02, 'S'),
                (0x04, 'R'),
                (0x08, 'P'),
                (0x10, '.'),
                (0x20, 'U'),
                (0x40, 'E'),
                (0x80, 'C'),
            ]
            .iter()
            .filter(|(bit, _)| value & bit != 0)
            .map(|(_, letter)| *letter)
            .collect();
            format!("[{letters}]")
        }
        "odtypes:ODError" => od_error(signed),
        "location:CLClientAuthorizationStatus" => match value {
            0 => "\"NotDetermined\"",
            1 => "\"Restricted\"",
            2 => "\"Denied\"",
            3 => "\"AuthorizedAlways\"",
            4 => "\"AuthorizedWhenInUse\"",
            _ => return Some(value.to_string()),
        }
        .to_string(),
        "location:CLDaemonStatus_Type::Reachability" => match value {
            0 => "\"kReachabilityUnavailable\"",
            1 => "\"kReachabilitySmall\"",
            2 => "\"kReachabilityLarge\"",
            _ => return Some(value.to_string()),
        }
        .to_string(),
        "location:IOMessage" => match value {
            0xe000_0240 => "\"CanSystemPowerOff\"",
            0xe000_0250 => "\"SystemWillPowerOff\"",
            0xe000_0270 => "\"CanSystemSleep\"",
            0xe000_0280 => "\"SystemWillSleep\"",
            0xe000_0290 => "\"SystemWillNotSleep\"",
            0xe000_0300 => "\"SystemHasPoweredOn\"",
            0xe000_0310 => "\"SystemWillRestart\"",
            0xe000_0320 => "\"SystemWillPowerOn\"",
            0xe000_0330 => "\"SystemPagingOff\"",
            _ => return Some(signed.to_string()),
        }
        .to_string(),
        "location:CLSubHarvesterIdentifier" => match value {
            10 => "\"Avenger\"".to_string(),
            _ => return None,
        },
        _ => return None,
    };
    Some(word)
}

/// Bytes of a kind a program names for itself, as the system writes
/// them: an address as an address, a DNS header as its fields.
fn typed_bytes(kind: &str, raw: &[u8]) -> Option<String> {
    if kind.contains("mask.hash") {
        return None;
    }
    let name = named_kind(kind)?;
    let be16 = |at: usize| u16::from_be_bytes([raw[at], raw[at + 1]]);
    let shown = match (name, raw.len()) {
        ("network:in_addr" | "mdnsresponder:ip_addr", 4) => {
            format!("{}.{}.{}.{}", raw[0], raw[1], raw[2], raw[3])
        }
        ("network:in6_addr" | "mdnsresponder:ip_addr", 16) => ipv6_text(raw),
        ("mdnsresponder:mac_addr", 6) => raw
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        ("mdnsresponder:domain_name", _) => domain_name(raw)?,
        ("mdns:dns.counts", 8) => {
            format!("{}/{}/{}/{}", be16(0), be16(2), be16(4), be16(6))
        }
        ("mdns:dns.idflags", 4) => {
            let (id, flags) = (be16(0), be16(2));
            format!(
                "id: 0x{id:04X} ({id}), flags: 0x{flags:04X} ({})",
                dns_flags(flags)
            )
        }
        ("mdns:dnshdr", 12) => {
            let (id, flags) = (be16(0), be16(2));
            format!(
                "id: 0x{id:04X} ({id}), flags: 0x{flags:04X} ({}), counts: {}/{}/{}/{}",
                dns_flags(flags),
                be16(4),
                be16(6),
                be16(8),
                be16(10)
            )
        }
        ("location:SqliteResult", 4) => {
            let code = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            format!("\"{}\"", sqlite_result(code))
        }
        _ => return None,
    };
    Some(shown)
}

/// An IPv6 address in its shortest form, as the system writes it.
fn ipv6_text(raw: &[u8]) -> String {
    let words: Vec<u16> = raw
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
        .collect();
    // The longest run of zero words, two or more, is written as `::`.
    let (mut best_at, mut best_len) = (None, 1);
    let mut at = 0;
    while at < words.len() {
        if words[at] == 0 {
            let start = at;
            while at < words.len() && words[at] == 0 {
                at += 1;
            }
            if at - start > best_len {
                (best_at, best_len) = (Some(start), at - start);
            }
        } else {
            at += 1;
        }
    }
    let hex = |word: &u16| format!("{word:x}");
    match best_at {
        Some(start) => format!(
            "{}::{}",
            words[..start].iter().map(hex).collect::<Vec<_>>().join(":"),
            words[start + best_len..]
                .iter()
                .map(hex)
                .collect::<Vec<_>>()
                .join(":")
        ),
        None => words.iter().map(hex).collect::<Vec<_>>().join(":"),
    }
}

/// A DNS name as it is kept: each label after its length, and a nought
/// at the end.
fn domain_name(raw: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let length = raw[at] as usize;
        if length == 0 {
            break;
        }
        let label = raw.get(at + 1..at + 1 + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        at += 1 + length;
    }
    if labels.is_empty() {
        return None;
    }
    Some(format!("{}.", labels.join(".")))
}

/// A DNS record type's name.
fn dns_type(number: i128) -> String {
    match number {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        24 => "SIG",
        25 => "KEY",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        39 => "DNAME",
        41 => "OPT",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        other => return other.to_string(),
    }
    .to_string()
}

/// The flags of a DNS header as `mDNSResponder` names them: whether a
/// query or a response, the operation, the bits set, the result.
fn dns_flags(flags: u16) -> String {
    let mut parts = vec![format!(
        "{}/{}",
        if flags & 0x8000 != 0 { "R" } else { "Q" },
        match (flags >> 11) & 0xf {
            0 => "Query".to_string(),
            1 => "IQuery".to_string(),
            2 => "Status".to_string(),
            4 => "Notify".to_string(),
            5 => "Update".to_string(),
            other => other.to_string(),
        }
    )];
    for (bit, name) in [
        (0x0400, "AA"),
        (0x0200, "TC"),
        (0x0100, "RD"),
        (0x0080, "RA"),
        (0x0020, "AD"),
        (0x0010, "CD"),
    ] {
        if flags & bit != 0 {
            parts.push(name.to_string());
        }
    }
    parts.push(
        match flags & 0xf {
            0 => "NoError",
            1 => "FormErr",
            2 => "ServFail",
            3 => "NXDomain",
            4 => "NotImp",
            5 => "Refused",
            6 => "YXDomain",
            7 => "YXRRSet",
            8 => "NXRRSet",
            9 => "NotAuth",
            10 => "NotZone",
            _ => "?",
        }
        .to_string(),
    );
    parts.join(", ")
}

/// An Open Directory error's name.
fn od_error(number: i128) -> String {
    match number {
        0 => "ODNoError",
        2 => "Not Found",
        1000 => "ODErrorSessionLocalOnlyDaemonInUse",
        1001 => "ODErrorSessionNormalDaemonInUse",
        1002 => "ODErrorSessionDaemonNotRunning",
        1003 => "ODErrorSessionDaemonRefused",
        1100 => "ODErrorSessionProxyCommunicationError",
        1101 => "ODErrorSessionProxyVersionMismatch",
        1102 => "ODErrorSessionProxyIPUnreachable",
        1103 => "ODErrorSessionProxyUnknownHost",
        2000 => "ODErrorNodeUnknownName",
        2001 => "ODErrorNodeUnknownType",
        2002 => "ODErrorNodeDisabled",
        2100 => "ODErrorNodeConnectionFailed",
        2200 => "ODErrorNodeUnknownHost",
        3000 => "ODErrorQuerySynchronize",
        3100 => "ODErrorQueryInvalidMatchType",
        3101 => "ODErrorQueryUnsupportedMatchType",
        3102 => "ODErrorQueryTimeout",
        4000 => "ODErrorRecordReadOnlyNode",
        4001 => "ODErrorRecordPermissionError",
        4100 => "ODErrorRecordParameterError",
        4101 => "ODErrorRecordInvalidType",
        4102 => "ODErrorRecordAlreadyExists",
        4103 => "ODErrorRecordTypeDisabled",
        4104 => "ODErrorRecordNoLongerExists",
        4200 => "ODErrorRecordAttributeUnknownType",
        4201 => "ODErrorRecordAttributeNotFound",
        4202 => "ODErrorRecordAttributeValueSchemaError",
        4203 => "ODErrorRecordAttributeValueNotFound",
        5000 => "ODErrorCredentialsInvalid",
        5001 => "ODErrorCredentialsInvalidComputer",
        5100 => "ODErrorCredentialsMethodNotSupported",
        5101 => "ODErrorCredentialsNotAuthorized",
        5102 => "ODErrorCredentialsParameterError",
        5103 => "ODErrorCredentialsOperationFailed",
        5200 => "ODErrorCredentialsServerUnreachable",
        5201 => "ODErrorCredentialsServerNotFound",
        5202 => "ODErrorCredentialsServerError",
        5203 => "ODErrorCredentialsServerTimeout",
        5204 => "ODErrorCredentialsContactPrimary",
        5205 => "ODErrorCredentialsServerCommunicationError",
        5300 => "ODErrorCredentialsAccountNotFound",
        5301 => "ODErrorCredentialsAccountDisabled",
        5302 => "ODErrorCredentialsAccountExpired",
        5303 => "ODErrorCredentialsAccountInactive",
        5304 => "ODErrorCredentialsAccountTemporarilyLocked",
        5305 => "ODErrorCredentialsAccountLocked",
        5400 => "ODErrorCredentialsPasswordExpired",
        5401 => "ODErrorCredentialsPasswordChangeRequired",
        5402 => "ODErrorCredentialsPasswordQualityFailed",
        5403 => "ODErrorCredentialsPasswordTooShort",
        5404 => "ODErrorCredentialsPasswordTooLong",
        5405 => "ODErrorCredentialsPasswordNeedsLetter",
        5406 => "ODErrorCredentialsPasswordNeedsDigit",
        5407 => "ODErrorCredentialsPasswordChangeTooSoon",
        5408 => "ODErrorCredentialsPasswordUnrecoverable",
        5500 => "ODErrorCredentialsInvalidLogonHours",
        6000 => "ODErrorPolicyUnsupported",
        6001 => "ODErrorPolicyOutOfRange",
        10000 => "ODErrorPluginOperationNotSupported",
        10001 => "ODErrorPluginError",
        10002 => "ODErrorDaemonError",
        10003 => "ODErrorPluginOperationTimeout",
        other => return other.to_string(),
    }
    .to_string()
}

/// A SQLite result code's name.
fn sqlite_result(code: u32) -> String {
    const NAMES: [&str; 29] = [
        "SQLITE_OK",
        "SQLITE_ERROR",
        "SQLITE_INTERNAL",
        "SQLITE_PERM",
        "SQLITE_ABORT",
        "SQLITE_BUSY",
        "SQLITE_LOCKED",
        "SQLITE_NOMEM",
        "SQLITE_READONLY",
        "SQLITE_INTERRUPT",
        "SQLITE_IOERR",
        "SQLITE_CORRUPT",
        "SQLITE_NOTFOUND",
        "SQLITE_FULL",
        "SQLITE_CANTOPEN",
        "SQLITE_PROTOCOL",
        "SQLITE_EMPTY",
        "SQLITE_SCHEMA",
        "SQLITE_TOOBIG",
        "SQLITE_CONSTRAINT",
        "SQLITE_MISMATCH",
        "SQLITE_MISUSE",
        "SQLITE_NOLFS",
        "SQLITE_AUTH",
        "SQLITE_FORMAT",
        "SQLITE_RANGE",
        "SQLITE_NOTADB",
        "SQLITE_NOTICE",
        "SQLITE_WARNING",
    ];
    match code {
        100 => "SQLITE_ROW".to_string(),
        101 => "SQLITE_DONE".to_string(),
        other => NAMES
            .get((other & 0xff) as usize)
            .map(|name| name.to_string())
            .unwrap_or_else(|| other.to_string()),
    }
}

/// What an error number of the system means, as `strerror` gives it.
fn errno(number: i128) -> String {
    const MEANINGS: [&str; 107] = [
        "Success",
        "Operation not permitted",
        "No such file or directory",
        "No such process",
        "Interrupted system call",
        "Input/output error",
        "Device not configured",
        "Argument list too long",
        "Exec format error",
        "Bad file descriptor",
        "No child processes",
        "Resource deadlock avoided",
        "Cannot allocate memory",
        "Permission denied",
        "Bad address",
        "Block device required",
        "Resource busy",
        "File exists",
        "Cross-device link",
        "Operation not supported by device",
        "Not a directory",
        "Is a directory",
        "Invalid argument",
        "Too many open files in system",
        "Too many open files",
        "Inappropriate ioctl for device",
        "Text file busy",
        "File too large",
        "No space left on device",
        "Illegal seek",
        "Read-only file system",
        "Too many links",
        "Broken pipe",
        "Numerical argument out of domain",
        "Result too large",
        "Resource temporarily unavailable",
        "Operation now in progress",
        "Operation already in progress",
        "Socket operation on non-socket",
        "Destination address required",
        "Message too long",
        "Protocol wrong type for socket",
        "Protocol not available",
        "Protocol not supported",
        "Socket type not supported",
        "Operation not supported",
        "Protocol family not supported",
        "Address family not supported by protocol family",
        "Address already in use",
        "Can't assign requested address",
        "Network is down",
        "Network is unreachable",
        "Network dropped connection on reset",
        "Software caused connection abort",
        "Connection reset by peer",
        "No buffer space available",
        "Socket is already connected",
        "Socket is not connected",
        "Can't send after socket shutdown",
        "Too many references: can't splice",
        "Operation timed out",
        "Connection refused",
        "Too many levels of symbolic links",
        "File name too long",
        "Host is down",
        "No route to host",
        "Directory not empty",
        "Too many processes",
        "Too many users",
        "Disc quota exceeded",
        "Stale NFS file handle",
        "Too many levels of remote in path",
        "RPC struct is bad",
        "RPC version wrong",
        "RPC prog. not avail",
        "Program version wrong",
        "Bad procedure for program",
        "No locks available",
        "Function not implemented",
        "Inappropriate file type or format",
        "Authentication error",
        "Need authenticator",
        "Device power is off",
        "Device error",
        "Value too large to be stored in data type",
        "Bad executable (or shared library)",
        "Bad CPU type in executable",
        "Shared library version mismatch",
        "Malformed Mach-o file",
        "Operation canceled",
        "Identifier removed",
        "No message of desired type",
        "Illegal byte sequence",
        "Attribute not found",
        "Bad message",
        "EMULTIHOP (Reserved)",
        "No message available on STREAM",
        "ENOLINK (Reserved)",
        "No STREAM resources",
        "Not a STREAM",
        "Protocol error",
        "STREAM ioctl timeout",
        "Operation not supported on socket",
        "Policy not found",
        "State not recoverable",
        "Previous owner died",
        "Interface output queue is full",
    ];
    match usize::try_from(number).ok().and_then(|n| MEANINGS.get(n)) {
        Some(meaning) => meaning.to_string(),
        None => format!("Unknown error: {number}"),
    }
}

/// Bytes as base64, with padding.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let whole = (group[0] as u32) << 16
            | (*group.get(1).unwrap_or(&0) as u32) << 8
            | *group.get(2).unwrap_or(&0) as u32;
        for place in 0..4 {
            if place <= group.len() {
                out.push(LETTERS[(whole >> (18 - 6 * place) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A number's bytes as a number, signed or not by how wide it is.
fn number(raw: &[u8], signed: bool) -> i128 {
    let mut wide = [0u8; 8];
    let length = raw.len().min(8);
    wide[..length].copy_from_slice(&raw[..length]);
    let value = u64::from_le_bytes(wide);
    if !signed {
        return value as i128;
    }
    match length {
        1 => value as u8 as i8 as i128,
        2 => value as u16 as i16 as i128,
        4 => value as u32 as i32 as i128,
        _ => value as i64 as i128,
    }
}

/// A value padded as a wording asks.
fn padded(text: String, width: usize, left: bool, zero: bool) -> String {
    let length = text.chars().count();
    if length >= width {
        return text;
    }
    let fill = width - length;
    if left {
        format!("{text}{}", " ".repeat(fill))
    } else if zero {
        let (sign, digits) = match text.strip_prefix('-') {
            Some(digits) => ("-", digits),
            None => ("", text.as_str()),
        };
        format!("{sign}{}{digits}", "0".repeat(fill))
    } else {
        format!("{}{text}", " ".repeat(fill))
    }
}

/// A number as C's `%e` writes it: one digit, the decimals asked for,
/// and an exponent of two digits or more with its sign.
fn exponent_form(value: f64, decimals: usize) -> String {
    let written = format!("{value:.decimals$e}");
    match written.split_once('e') {
        Some((digits, power)) => {
            let power: i32 = power.parse().unwrap_or(0);
            let sign = if power < 0 { '-' } else { '+' };
            format!("{digits}e{sign}{:02}", power.unsigned_abs())
        }
        None => written,
    }
}

/// A number as C's `%g` writes it: so many digits that count, in the
/// shorter of the two forms, without the zeros at the end.
fn shortest_form(value: f64, precision: Option<usize>, keep_zeros: bool) -> String {
    let digits = match precision {
        Some(0) => 1,
        Some(given) => given,
        None => 6,
    };
    if value == 0.0 {
        let zero = if value.is_sign_negative() { "-0" } else { "0" };
        return if keep_zeros {
            format!("{zero}.{}", "0".repeat(digits - 1))
        } else {
            zero.to_string()
        };
    }
    // The power of ten it has once rounded to that many digits.
    let rounded = format!("{value:.*e}", digits - 1);
    let power: i32 = rounded
        .split_once('e')
        .and_then(|(_, power)| power.parse().ok())
        .unwrap_or(0);
    let written = if power < -4 || power >= digits as i32 {
        exponent_form(value, digits - 1)
    } else {
        format!("{value:.*}", (digits as i32 - 1 - power).max(0) as usize)
    };
    if keep_zeros {
        return written;
    }
    let (number, power) = match written.split_once('e') {
        Some((number, power)) => (number, Some(power)),
        None => (written.as_str(), None),
    };
    let number = if number.contains('.') {
        number.trim_end_matches('0').trim_end_matches('.')
    } else {
        number
    };
    match power {
        Some(power) => format!("{number}e{power}"),
        None => number.to_string(),
    }
}

/// A wording with its values put in.
pub(crate) fn rendered(format: &str, values: &[Item]) -> String {
    let mut out = String::with_capacity(format.len() + 32);
    // A record that carries no values at all for a wording that takes
    // some is one whose values the system did not keep.
    let lone = values.is_empty();
    let mut values = values.iter().peekable();
    let chars: Vec<char> = format.chars().collect();
    let mut at = 0usize;
    while at < chars.len() {
        if chars[at] != '%' {
            out.push(chars[at]);
            at += 1;
            continue;
        }
        if chars.get(at + 1) == Some(&'%') {
            out.push('%');
            at += 2;
            continue;
        }
        let begun = at;
        at += 1;
        // What stands in braces says how a value is kept and shown.
        let mut kind = String::new();
        if chars.get(at) == Some(&'{') {
            let Some(end) = chars[at..].iter().position(|c| *c == '}') else {
                out.push('%');
                at = begun + 1;
                continue;
            };
            kind = chars[at + 1..at + end].iter().collect();
            at += end + 1;
        }
        let (mut left, mut zero, mut plus, mut alternate) = (false, false, false, false);
        while let Some(flag) = chars.get(at) {
            match flag {
                '-' => left = true,
                '0' => zero = true,
                '+' => plus = true,
                '#' => alternate = true,
                ' ' | '\'' => {}
                _ => break,
            }
            at += 1;
        }
        let digits = |at: &mut usize| {
            let mut value: Option<usize> = None;
            while let Some(digit) = chars.get(*at).and_then(|c| c.to_digit(10)) {
                value = Some(value.unwrap_or(0).saturating_mul(10) + digit as usize);
                *at += 1;
            }
            value
        };
        let mut width = digits(&mut at).unwrap_or(0);
        if chars.get(at) == Some(&'*') {
            at += 1;
            if let Some(Item::Precision(given)) = values.peek() {
                width = *given;
                values.next();
            }
        }
        let mut precision: Option<usize> = None;
        if chars.get(at) == Some(&'.') {
            at += 1;
            if chars.get(at) == Some(&'*') {
                at += 1;
                if let Some(Item::Precision(given)) = values.peek() {
                    precision = Some(*given);
                    values.next();
                }
            } else {
                precision = Some(digits(&mut at).unwrap_or(0));
            }
        }
        while matches!(chars.get(at), Some('h' | 'l' | 'q' | 'L' | 'z' | 't' | 'j')) {
            at += 1;
        }
        let Some(conversion) = chars.get(at).copied() else {
            out.extend(&chars[begun..]);
            break;
        };
        at += 1;
        // A precision the record gives may come without the wording
        // asking for one.
        while let Some(Item::Precision(given)) = values.peek() {
            precision = Some(*given);
            values.next();
        }
        // A whole number's precision is the fewest digits it is written
        // with, and where one is given a zero flag fills nothing.
        let digits_of = |digits: String| match precision {
            // Nought to no digits at all is nothing.
            Some(0) if digits == "0" => String::new(),
            Some(fewest) if digits.len() < fewest => {
                format!("{}{digits}", "0".repeat(fewest - digits.len()))
            }
            _ => digits,
        };
        let value = values.next();
        // A value the system did not keep is said as it is: no width is
        // filled out for it.
        let kept = !matches!(value, Some(Item::Private)) && !(value.is_none() && lone);
        let whole = matches!(value, Some(Item::Number(_)))
            && matches!(
                conversion,
                'd' | 'i' | 'D' | 'u' | 'U' | 'x' | 'X' | 'o' | 'O'
            );
        let typed = match value {
            Some(Item::Number(raw)) => typed_number(&kind, raw),
            Some(Item::Bytes(raw)) => typed_bytes(&kind, raw),
            _ => None,
        };
        // A value written as a word is not padded to the width a number
        // was asked for.
        let decoded = typed.is_some();
        let shown = if let Some(typed) = typed {
            typed
        } else {
            match (conversion, value) {
                ('m', value) => match value {
                    Some(Item::Number(raw)) => number(raw, true).to_string(),
                    _ => String::new(),
                },
                (_, None) if lone => "<private>".to_string(),
                (_, None) => "<decode: missing data>".to_string(),
                (_, Some(Item::Private)) => "<private>".to_string(),
                (_, Some(Item::Absent)) => "(null)".to_string(),
                (_, Some(Item::Precision(_))) => String::new(),
                (_, Some(Item::Text(text))) => {
                    let text: String = match precision {
                        Some(most) => text.chars().take(most).collect(),
                        None => text.clone(),
                    };
                    if kind.contains("location:escape_only") {
                        let escaped = text
                            .replace('\\', "\\\\")
                            .replace('"', "\\\"")
                            .replace('/', "\\/");
                        format!("\"{escaped}\"")
                    } else {
                        text
                    }
                }
                (_, Some(Item::Bytes(bytes))) => {
                    if kind.contains("uuid_t") && bytes.len() == 16 {
                        uuid_text(bytes)
                    } else if kind.contains("mask.hash") {
                        format!("<mask.hash: '{}'>", base64(bytes))
                    } else {
                        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
                        format!("'{}'", hex.join(" "))
                    }
                }
                (conversion, Some(Item::Number(raw))) => {
                    let shout = kind.contains("BOOL");
                    let kind = kind.to_ascii_lowercase();
                    match conversion {
                        'd' | 'i' | 'D' => {
                            let value = number(raw, true);
                            if shout {
                                if value != 0 { "YES" } else { "NO" }.to_string()
                            } else if kind.contains("errno") {
                                format!("[{value}: {}]", errno(value))
                            } else if kind.contains("bool") {
                                (value != 0).to_string()
                            } else {
                                let sign = if value < 0 {
                                    "-"
                                } else if plus {
                                    "+"
                                } else {
                                    ""
                                };
                                format!("{sign}{}", digits_of(value.unsigned_abs().to_string()))
                            }
                        }
                        'u' | 'U' => digits_of(number(raw, false).to_string()),
                        'x' => {
                            let value = number(raw, false);
                            let text = digits_of(format!("{value:x}"));
                            // Nought is marked as no base.
                            if alternate && value != 0 {
                                format!("0x{text}")
                            } else {
                                text
                            }
                        }
                        'X' => {
                            let value = number(raw, false);
                            let text = digits_of(format!("{value:X}"));
                            if alternate && value != 0 {
                                format!("0X{text}")
                            } else {
                                text
                            }
                        }
                        'o' | 'O' => digits_of(format!("{:o}", number(raw, false))),
                        'p' => format!("0x{:x}", number(raw, false)),
                        'c' | 'C' => char::from_u32(number(raw, false) as u32)
                            .map(String::from)
                            .unwrap_or_default(),
                        'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A' => {
                            let value = if raw.len() == 4 {
                                f32::from_bits(number(raw, false) as u32) as f64
                            } else {
                                f64::from_bits(number(raw, false) as u64)
                            };
                            match conversion {
                                _ if value.is_nan() => "nan".to_string(),
                                _ if value.is_infinite() && value > 0.0 => "inf".to_string(),
                                _ if value.is_infinite() => "-inf".to_string(),
                                'f' | 'F' => format!("{value:.*}", precision.unwrap_or(6)),
                                'e' => exponent_form(value, precision.unwrap_or(6)),
                                'E' => exponent_form(value, precision.unwrap_or(6)).to_uppercase(),
                                'g' => shortest_form(value, precision, alternate),
                                'G' => shortest_form(value, precision, alternate).to_uppercase(),
                                _ => format!("{value}"),
                            }
                        }
                        _ => number(raw, true).to_string(),
                    }
                }
            }
        };
        if kept && decoded {
            out.push_str(&shown);
        } else if kept {
            let zero = zero && !(whole && precision.is_some());
            out.push_str(&padded(shown, width, left, zero));
        } else {
            out.push_str(&shown);
        }
    }
    out
}

fn level(kind: u8) -> Option<&'static str> {
    Some(match kind {
        0x00 => "Default",
        0x01 => "Info",
        0x02 => "Debug",
        0x10 => "Error",
        0x11 => "Fault",
        _ => return None,
    })
}

struct Trace<'s, 'a> {
    source: &'s str,
    store: String,
    boot: Option<String>,
    clock: &'s Clock,
    strings: &'s mut Strings<'a>,
    counts: HashMap<&'static str, u64>,
    /// The values of records too long for their own chunk, by the
    /// process and the number a record names them with: what is shown,
    /// and what the system kept apart.
    oversize: HashMap<(u64, u32, u32), (Vec<u8>, Vec<u8>)>,
}

impl Trace<'_, '_> {
    fn blank(&self) -> Map<String, Value> {
        let mut entry = Map::new();
        for field in FIELDS {
            entry.insert(field.to_string(), Value::Null);
        }
        entry.insert("source".into(), json!(self.source));
        entry.insert("store".into(), json!(self.store));
        entry.insert("boot_uuid".into(), json!(self.boot.as_deref().map(dashed)));
        entry
    }

    /// The records of one process's chunk.
    fn firehose(
        &mut self,
        chunk: &[u8],
        processes: &HashMap<(u64, u32), Process>,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        let (Some(first), Some(second), Some(public), Some(private_at), Some(base)) = (
            u64_at(chunk, 0),
            u32_at(chunk, 8),
            u16_at(chunk, 16),
            u16_at(chunk, 18),
            u64_at(chunk, 24),
        ) else {
            return Ok(());
        };
        let none = Process::default();
        let process = processes.get(&(first, second)).unwrap_or(&none);
        let end = (16 + public as usize).min(chunk.len());
        // What the system kept apart is at the end of the chunk, and
        // records point into it by where it would stand in a full one.
        let private_base = private_at as usize;
        let private: &[u8] = if private_base < 0x1000 {
            let length = 0x1000 - private_base;
            chunk
                .len()
                .checked_sub(length)
                .and_then(|from| chunk.get(from..))
                .unwrap_or_default()
        } else {
            &[]
        };
        let mut at = 32usize;
        while at + 24 <= end {
            let kind = chunk[at];
            let log_type = chunk[at + 1];
            let flags = u16_at(chunk, at + 2).unwrap_or(0);
            let location = u32_at(chunk, at + 4).unwrap_or(0);
            let thread = u64_at(chunk, at + 8).unwrap_or(0);
            let low = u32_at(chunk, at + 16).unwrap_or(0) as u64;
            let high = u16_at(chunk, at + 20).unwrap_or(0) as u64;
            let size = u16_at(chunk, at + 22).unwrap_or(0) as usize;
            if kind == 0 && size == 0 {
                break;
            }
            let Some(data) = chunk.get(at + 24..at + 24 + size) else {
                break;
            };
            at = (at + 24 + size + 7) & !7;
            let event_type = match kind {
                2 => "activity",
                3 => "trace",
                4 => "log",
                6 => "signpost",
                7 => "loss",
                _ => continue,
            };
            let ticks = base + (low | high << 32);
            let mut entry = self.begin(event_type, process, ticks, Some(thread));
            if matches!(kind, 2 | 4 | 6) {
                self.message(
                    &mut entry,
                    process,
                    (kind, log_type, flags, location),
                    data,
                    private,
                    private_base,
                    (first, second),
                );
            }
            sink(Value::Object(entry))?;
        }
        Ok(())
    }

    /// The start of an entry for a record of a process at a moment.
    fn begin(
        &mut self,
        event_type: &'static str,
        process: &Process,
        ticks: u64,
        thread: Option<u64>,
    ) -> Map<String, Value> {
        *self.counts.entry(event_type).or_default() += 1;
        let mut entry = self.blank();
        entry.insert("event_type".into(), json!(event_type));
        entry.insert("mach_time".into(), json!(ticks));
        entry.insert(
            "time".into(),
            json!(self
                .boot
                .as_deref()
                .and_then(|boot| self.clock.time(boot, ticks))),
        );
        entry.insert("thread_id".into(), json!(thread));
        entry.insert("pid".into(), json!(process.pid));
        entry.insert("user_id".into(), json!(process.euid));
        let main = process.main_uuid.clone();
        entry.insert("process_uuid".into(), json!(main.as_deref().map(dashed)));
        let image = main.as_deref().and_then(|uuid| self.strings.image(uuid));
        entry.insert("process".into(), json!(image));
        entry
    }

    /// The values of a record too long for its own chunk, kept for the
    /// record that names them.
    fn keep_oversize(&mut self, chunk: &[u8]) {
        let (Some(first), Some(second), Some(number), Some(shown), Some(apart)) = (
            u64_at(chunk, 0),
            u32_at(chunk, 8),
            u32_at(chunk, 24),
            u16_at(chunk, 28),
            u16_at(chunk, 30),
        ) else {
            return;
        };
        let end = (32 + shown as usize).min(chunk.len());
        let public = chunk.get(32..end).unwrap_or_default().to_vec();
        let private = chunk
            .get(end..(end + apart as usize).min(chunk.len()))
            .unwrap_or_default()
            .to_vec();
        self.oversize
            .insert((first, second, number), (public, private));
    }

    /// A message logged whole, with no wording kept apart from it.
    fn simple(
        &mut self,
        chunk: &[u8],
        processes: &HashMap<(u64, u32), Process>,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        let (Some(first), Some(second), Some(ticks), Some(thread), Some(level_of)) = (
            u64_at(chunk, 0),
            u64_at(chunk, 8),
            u64_at(chunk, 16),
            u64_at(chunk, 24),
            chunk.get(13).copied(),
        ) else {
            return Ok(());
        };
        let none = Process::default();
        let process = processes.get(&(first, second as u32)).unwrap_or(&none);
        let mut entry = self.begin("log", process, ticks, Some(thread));
        entry.insert("level".into(), json!(level(level_of)));
        let sender = chunk.get(40..56).map(|raw| bare(&uuid_text(raw)));
        if let Some(sender) = sender.filter(|uuid| uuid.chars().any(|c| c != '0')) {
            let shared = chunk.get(56..72).map(|raw| bare(&uuid_text(raw)));
            let path = self.strings.image(&sender).or_else(|| {
                self.strings
                    .shared(&shared.unwrap_or_default())?
                    .library_named(&sender)
            });
            entry.insert("sender".into(), json!(path));
            entry.insert("sender_uuid".into(), json!(dashed(&sender)));
        }
        let subsystem = u32_at(chunk, 76).unwrap_or(0) as usize;
        let message = u32_at(chunk, 80).unwrap_or(0) as usize;
        if subsystem > 0 {
            entry.insert("subsystem".into(), json!(text_at(chunk, 84)));
        }
        let from = 84 + subsystem;
        let text = chunk
            .get(from..(from + message).min(chunk.len()))
            .and_then(|bytes| text_at(bytes, 0));
        // Given as it was logged: the system trims the end of a message
        // it puts together from a wording, and not of one logged whole.
        entry.insert("message".into(), json!(text));
        sink(Value::Object(entry))
    }

    /// A program's account of its own state, given when asked: what it
    /// is called, and what it gave.
    fn state(
        &mut self,
        chunk: &[u8],
        processes: &HashMap<(u64, u32), Process>,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        let (Some(first), Some(second), Some(ticks)) =
            (u64_at(chunk, 0), u32_at(chunk, 8), u64_at(chunk, 16))
        else {
            return Ok(());
        };
        let none = Process::default();
        let process = processes.get(&(first, second)).unwrap_or(&none);
        let mut entry = self.begin("state", process, ticks, None);
        entry.insert("activity_id".into(), json!(activity(chunk, 24)));
        let sender = chunk.get(32..48).map(|raw| bare(&uuid_text(raw)));
        if let Some(sender) = sender {
            entry.insert("sender".into(), json!(self.strings.image(&sender)));
            entry.insert("sender_uuid".into(), json!(dashed(&sender)));
        }
        entry.insert("message".into(), json!(text_at(chunk, 56 + 128)));
        // What kind of data it is and how long, then two names for
        // what reads a kind of the program's own, the title, the data.
        if let (Some(kind), Some(size)) = (u32_at(chunk, 48), u32_at(chunk, 52)) {
            let data = chunk
                .get(248..(248 + size as usize).min(chunk.len()))
                .unwrap_or_default();
            let mut state = Map::new();
            state.insert(
                "kind".into(),
                match kind {
                    1 => json!("plist"),
                    2 => json!("protobuf"),
                    3 => json!("custom"),
                    other => json!(other),
                },
            );
            let values = (kind == 1).then(|| crate::plist::read(data).ok()).flatten();
            match values {
                Some(values) => {
                    state.insert("values".into(), values.to_json());
                }
                None => {
                    let named = |at: usize| {
                        chunk
                            .get(at..at + 64)
                            .and_then(|field| text_at(field, 0))
                            .filter(|name| !name.is_empty())
                    };
                    state.insert("decoder_library".into(), json!(named(56)));
                    state.insert("decoder_type".into(), json!(named(120)));
                    state.insert("data".into(), json!(base64(data)));
                }
            }
            entry.insert("state".into(), Value::Object(state));
        }
        sink(Value::Object(entry))
    }

    /// What a log or signpost record says.
    fn message(
        &mut self,
        entry: &mut Map<String, Value>,
        process: &Process,
        (kind, log_type, flags, location): (u8, u8, u16, u32),
        data: &[u8],
        private: &[u8],
        private_base: usize,
        ids: (u64, u32),
    ) {
        let mut at = 0usize;
        if flags & 0x0001 != 0 {
            entry.insert("activity_id".into(), json!(activity(data, at)));
            at += 8;
        }
        if kind == 2 {
            // An activity begun: the process's own number for itself,
            // the activity this one is within, and then its own.
            if flags & 0x0010 != 0 {
                at += 8;
            }
            if flags & 0x0200 != 0 {
                entry.insert("parent_activity_id".into(), json!(activity(data, at)));
                at += 8;
            }
            entry.insert("activity_id".into(), json!(activity(data, at)));
            at += 8;
        }
        // What the system kept apart for this record: where it starts,
        // counted as the chunk counts, and how long it is.
        let mut apart: &[u8] = &[];
        if flags & 0x0100 != 0 {
            let from = (u16_at(data, at).unwrap_or(0) as usize).checked_sub(private_base);
            let length = u16_at(data, at + 2).unwrap_or(0) as usize;
            apart = from
                .and_then(|from| private.get(from..(from + length).min(private.len())))
                .unwrap_or_default();
            at += 4;
        }
        // Four bytes more, which are not understood, come with this.
        if flags & 0x0040 != 0 {
            at += 4;
        }
        let counter = u32_at(data, at).unwrap_or(0) as u64;
        at += 4;
        let location = location as u64;
        // Where this record's wordings are, and the high bits of a place
        // in the shared file where the record gives them.
        let (place, high): (Place, u64) = match flags & 0x000e {
            0x2 => (
                Place::Text(process.main_uuid.clone().unwrap_or_default()),
                0,
            ),
            0x4 => {
                let mut high = 0;
                if flags & 0x0020 != 0 {
                    high = (u16_at(data, at).unwrap_or(0) as u64) << 31;
                    at += 2;
                }
                (Place::Shared, high)
            }
            0x8 => {
                let whole = (u16_at(data, at).unwrap_or(0) as u64) << 32 | counter;
                at += 2;
                let image = process
                    .images
                    .iter()
                    .find(|(load, size, _)| whole >= *load && whole < load + size)
                    .map(|(_, _, uuid)| uuid.clone());
                (image.map(Place::Text).unwrap_or(Place::Unlisted), 0)
            }
            0xa => {
                let uuid = data.get(at..at + 16).map(|raw| bare(&uuid_text(raw)));
                at += 16;
                (Place::Text(uuid.unwrap_or_default()), 0)
            }
            0xc => {
                if flags & 0x0020 != 0 {
                    at += 2;
                }
                let high = (u16_at(data, at).unwrap_or(0) as u64) << 31;
                at += 2;
                (Place::Shared, high)
            }
            _ => (Place::Unknown, 0),
        };
        let wording = if flags & 0x000e == 0x4 && location & 0x8000_0000 != 0 {
            Wording::default()
        } else {
            self.wording_at(process, &place, location | high)
        };
        if flags & 0x0200 != 0 && kind != 2 {
            let id = u16_at(data, at).unwrap_or(0);
            at += 2;
            if let Some((subsystem, category)) = process.subsystems.get(&id) {
                entry.insert("subsystem".into(), json!(subsystem));
                entry.insert("category".into(), json!(category));
            }
        }
        if kind == 6 {
            entry.insert("signpost_id".into(), json!(u64_at(data, at)));
            at += 8;
            entry.insert(
                "level".into(),
                json!(match log_type & 0x0f {
                    1 => "begin",
                    2 => "end",
                    _ => "event",
                }),
            );
            entry.insert(
                "signpost_scope".into(),
                json!(match log_type & 0xc0 {
                    0x40 => Some("process"),
                    0x80 => Some("system"),
                    0xc0 => Some("thread"),
                    _ => None,
                }),
            );
        } else if kind == 4 {
            entry.insert("level".into(), json!(level(log_type)));
        }
        // How many days the program asked for the record to be kept. macOS
        // leaves a record in its file after that, and stops showing it.
        if flags & 0x0400 != 0 {
            if let Some(days) = data.get(at) {
                entry.insert("time_to_live_days".into(), json!(days));
            }
            at += 1;
        }
        let mut elsewhere: Option<u32> = None;
        if flags & 0x0800 != 0 {
            elsewhere = u16_at(data, at).map(u32::from);
            at += 2;
        }
        // A signpost's name is a wording of its own, kept where the
        // record's wording is.
        if kind == 6 && flags & 0x8000 != 0 {
            let mut offset = u32_at(data, at).unwrap_or(0) as u64;
            at += 4;
            if flags & 0x000e == 0xc {
                offset |= (u16_at(data, at).unwrap_or(0) as u64) << 31;
                at += 2;
            } else {
                offset |= high;
            }
            entry.insert(
                "signpost_name".into(),
                json!(self.wording_at(process, &place, offset).format),
            );
        }
        // A wording whose place has its top bit set is no wording: the
        // message is the one text the record carries.
        let dynamic = location & 0x8000_0000 != 0;
        let format = if dynamic {
            Some("%s".to_string())
        } else {
            wording.format.clone()
        };
        let mut wording = wording;
        if wording.sender_uuid.is_none() && matches!(flags & 0x000e, 0x4 | 0xc) {
            // No wording to say which library: the place in the code
            // the message was logged from says.
            if let Some(uuid) = &process.dsc_uuid {
                (wording.sender, wording.sender_uuid) = self.strings.shared_at(uuid, counter);
            }
        }
        entry.insert("sender".into(), json!(wording.sender));
        entry.insert(
            "sender_uuid".into(),
            json!(wording.sender_uuid.as_deref().map(dashed)),
        );
        match &format {
            Some(name) if kind == 2 => {
                entry.insert("message".into(), json!(name));
            }
            Some(format) => {
                let kept = elsewhere.and_then(|number| self.oversize.get(&(ids.0, ids.1, number)));
                let values = match kept {
                    Some((shown, apart)) => items(shown, apart, 0),
                    None => items(data.get(at..).unwrap_or_default(), apart, 0),
                };
                // The system shows a message without the space or line
                // end it was logged with.
                entry.insert(
                    "message".into(),
                    json!(rendered(format, &values).trim_end()),
                );
                entry.insert("format".into(), json!(format));
            }
            None => {
                entry.insert("error".into(), json!(wording.error));
            }
        }
    }

    /// The wording at `offset` in `place`.
    fn wording_at(&mut self, process: &Process, place: &Place, offset: u64) -> Wording {
        match place {
            Place::Text(uuid) => self.strings.in_text(uuid, offset),
            Place::Shared => self.shared(process, offset),
            Place::Unlisted => Wording {
                error: Some("the image the message is from is not listed".to_string()),
                ..Wording::default()
            },
            Place::Unknown => Wording {
                error: Some("the message's wording is kept in a way that is not known".to_string()),
                ..Wording::default()
            },
        }
    }

    fn shared(&mut self, process: &Process, offset: u64) -> Wording {
        match &process.dsc_uuid {
            Some(uuid) => self.strings.in_shared(uuid, offset),
            None => Wording {
                error: Some("the process names no shared file of wordings".to_string()),
                ..Wording::default()
            },
        }
    }
}

/// The number of an activity: the low 63 bits of the eight a record
/// keeps it in, the top one being set on every one.
fn activity(data: &[u8], at: usize) -> Option<u64> {
    u64_at(data, at).map(|raw| raw & 0x7fff_ffff_ffff_ffff)
}

/// An identifier with its dashes, from its digits alone.
fn dashed(bare: &str) -> String {
    if bare.len() != 32 || !bare.is_ascii() {
        return bare.to_string();
    }
    format!(
        "{}-{}-{}-{}-{}",
        &bare[..8],
        &bare[8..12],
        &bare[12..16],
        &bare[16..20],
        &bare[20..]
    )
}

/// What kind of file a source is, with the identifier it is named by
/// where it is a file of wordings.
enum Kind {
    Trace,
    Clock,
    Text(String),
    Shared(String),
    Other,
}

fn kind(path: &str) -> Kind {
    let path = path.replace('\\', "/");
    let lower = path.to_ascii_lowercase();
    let parts: Vec<&str> = path.split('/').collect();
    let name = parts.last().copied().unwrap_or_default();
    let folder = parts.len().checked_sub(2).map(|index| parts[index]);
    if lower.ends_with(".tracev3") {
        Kind::Trace
    } else if lower.ends_with(".timesync") {
        Kind::Clock
    } else if lower.contains("/uuidtext/") {
        match folder {
            Some(folder) if folder.eq_ignore_ascii_case("dsc") => Kind::Shared(bare(name)),
            Some(folder) if folder.len() == 2 => Kind::Text(bare(&format!("{folder}{name}"))),
            _ => Kind::Other,
        }
    } else {
        Kind::Other
    }
}

impl Parser for UnifiedLog {
    fn artifact_id(&self) -> &'static str {
        "unified_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn together(&self) -> bool {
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
        let logs = Logs::of(sources)?;
        let mut worker = logs.worker();
        let mut parts = Vec::new();
        for index in 0..logs.parts() {
            parts.push(worker.part(index, sink)?);
        }
        Ok(logs.summary(parts))
    }

    fn divided(&self) -> bool {
        true
    }

    fn apart<'a>(
        &self,
        sources: &'a [SourceFile],
    ) -> Option<Result<Box<dyn Apart + 'a>, ParseError>> {
        Some(Logs::of(sources).map(|logs| Box::new(logs) as Box<dyn Apart + 'a>))
    }
}

/// The logs to be read, each trace file a part of its own: nothing a
/// record needs is in another, only in the clock and the wordings.
struct Logs<'a> {
    clock: Clock,
    files: Files<'a>,
    traces: Vec<&'a SourceFile>,
}

impl<'a> Logs<'a> {
    fn of(sources: &'a [SourceFile]) -> Result<Self, ParseError> {
        let mut logs = Logs {
            clock: Clock::default(),
            files: Files::default(),
            traces: Vec::new(),
        };
        for source in sources {
            match kind(&source.original_path) {
                Kind::Trace => logs.traces.push(source),
                Kind::Clock => logs.clock.add(&bytes_of(source)?),
                Kind::Text(uuid) => {
                    logs.files.text_files.insert(uuid, source);
                }
                Kind::Shared(uuid) => {
                    logs.files.shared_files.insert(uuid, source);
                }
                Kind::Other => {}
            }
        }
        logs.clock.sort();
        Ok(logs)
    }
}

impl Apart for Logs<'_> {
    fn parts(&self) -> usize {
        self.traces.len()
    }

    fn worker(&self) -> Box<dyn PartWorker + '_> {
        Box::new(Reading {
            logs: self,
            strings: Strings {
                files: &self.files,
                texts: HashMap::new(),
                shared: HashMap::new(),
                found: HashMap::new(),
            },
        })
    }

    fn summary(&self, parts: Vec<Value>) -> Value {
        let mut counts: HashMap<String, u64> = HashMap::new();
        for part in &parts {
            for (name, count) in part.as_object().into_iter().flatten() {
                *counts.entry(name.clone()).or_default() += count.as_u64().unwrap_or(0);
            }
        }
        json!({ "records": counts })
    }
}

/// One thread's reading of trace files.
struct Reading<'s> {
    logs: &'s Logs<'s>,
    strings: Strings<'s>,
}

impl PartWorker for Reading<'_> {
    fn part(
        &mut self,
        index: usize,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let source = self.logs.traces[index];
        let path = source.original_path.replace('\\', "/");
        let parts: Vec<&str> = path.split('/').collect();
        let store = parts.len().checked_sub(2).map(|index| parts[index]);
        let mut trace = Trace {
            source: &source.original_path,
            store: store.unwrap_or_default().to_string(),
            boot: None,
            clock: &self.logs.clock,
            strings: &mut self.strings,
            counts: HashMap::new(),
            oversize: HashMap::new(),
        };
        let bytes = bytes_of(source)?;
        let mut processes = HashMap::new();
        let mut failed: Option<String> = None;
        if u32_at(&bytes, 0) != Some(0x1000) {
            failed = Some("not a trace file".to_string());
        }
        for (tag, body) in chunks(&bytes) {
            if failed.is_some() {
                break;
            }
            match tag {
                0x1000 => {
                    // The start the file was written in is in one of
                    // the header's own parts.
                    let mut at = 40usize;
                    while let (Some(part), Some(length)) = (u32_at(body, at), u32_at(body, at + 4))
                    {
                        if part == 0x6102 {
                            trace.boot = body.get(at + 8..at + 24).map(|raw| bare(&uuid_text(raw)));
                        }
                        at += 8 + length as usize;
                    }
                }
                0x600b => processes = catalog(body).unwrap_or_default(),
                0x600d => match decoded(body) {
                    Ok(set) => {
                        for (inner, chunk) in chunks(&set) {
                            match inner {
                                0x6001 => trace.firehose(chunk, &processes, sink)?,
                                0x6002 => trace.keep_oversize(chunk),
                                0x6003 => trace.state(chunk, &processes, sink)?,
                                0x6004 => trace.simple(chunk, &processes, sink)?,
                                _ => {}
                            }
                        }
                    }
                    Err(why) => failed = Some(why),
                },
                _ => {}
            }
        }
        if let Some(why) = failed {
            let mut entry = trace.blank();
            entry.insert("error".into(), json!(why));
            sink(Value::Object(entry))?;
        }
        Ok(json!(trace.counts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wording_has_its_values_put_in() {
        let n = |value: i64, size: usize| Item::Number(value.to_le_bytes()[..size].to_vec());
        let text = |text: &str| Item::Text(text.to_string());
        assert_eq!(
            rendered(
                "%{public}s took %d ms (%5.1f%%) at %#x",
                &[
                    text("sync"),
                    n(-3, 4),
                    Item::Number(12.5f64.to_le_bytes().to_vec()),
                    n(255, 8)
                ]
            ),
            "sync took -3 ms ( 12.5%) at 0xff"
        );
        assert_eq!(
            rendered("%@ and %{private}@", &[text("a"), Item::Private]),
            "a and <private>"
        );
        assert_eq!(
            rendered(
                "%.*s|%04u|%-4d|",
                &[Item::Precision(2), text("abcdef"), n(7, 4), n(5, 4)]
            ),
            "ab|0007|5   |"
        );
        assert_eq!(
            rendered(
                "%{public,uuid_t}.16P",
                &[Item::Precision(16), Item::Bytes(vec![0xab; 16])]
            ),
            "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB"
        );
        assert_eq!(
            rendered("%d of %d", &[n(1, 4)]),
            "1 of <decode: missing data>"
        );
        assert_eq!(rendered("100%", &[]), "100%");
        // A whole number's precision is its fewest digits, and a width
        // is not filled out for a value that was not kept.
        assert_eq!(
            rendered(
                "%16.16llx|%.3d|%08.3u|%6.2x|%016llX|%5d|",
                &[
                    n(0xab, 8),
                    n(-7, 4),
                    n(5, 4),
                    n(1, 4),
                    Item::Private,
                    Item::Private
                ]
            ),
            "00000000000000ab|-007|     005|    01|<private>|<private>|"
        );
        assert_eq!(rendered("%8s|%04d|", &[]), "<private>|<private>|");
        // Nought has no mark of its base, and to no digits is nothing.
        assert_eq!(
            rendered(
                "%#x|%#x|%#llX|%.0d|%.0d|",
                &[n(0, 4), n(26, 4), n(0, 8), n(0, 4), n(3, 4)]
            ),
            "0|0x1a|0||3|"
        );
        let f = |value: f64| Item::Number(value.to_le_bytes().to_vec());
        assert_eq!(
            rendered(
                "%g|%g|%g|%g|%g|%.3g|%e|%.2E|%g",
                &[
                    f(0.0),
                    f(0.75),
                    f(1234567.0),
                    f(0.00001234),
                    f(100000.0),
                    f(2.0),
                    f(15.0),
                    f(0.000123),
                    f(86400.123456)
                ]
            ),
            "0|0.75|1.23457e+06|1.234e-05|100000|2|1.500000e+01|1.23E-04|86400.1"
        );
        assert_eq!(rendered("%@ asked %@", &[]), "<private> asked <private>");
        assert_eq!(
            rendered(
                "%{errno}d, %{bool}d, %{BOOL}d, %@",
                &[n(2, 4), n(1, 4), n(0, 4), Item::Absent]
            ),
            "[2: No such file or directory], true, NO, (null)"
        );
        assert_eq!(
            rendered(
                "%{mask.hash}@ %f",
                &[
                    Item::Bytes(vec![1, 2, 3, 4]),
                    Item::Number(f64::NAN.to_le_bytes().to_vec())
                ]
            ),
            "<mask.hash: 'AQIDBA=='> nan"
        );
    }

    /// A chunk: its tag, its length and what it holds, padded.
    fn chunk(tag: u32, body: &[u8]) -> Vec<u8> {
        let mut out = tag.to_le_bytes().to_vec();
        out.extend(0x11u32.to_le_bytes());
        out.extend((body.len() as u64).to_le_bytes());
        out.extend(body);
        out.resize(out.len().div_ceil(8) * 8, 0);
        out
    }

    const BOOT: [u8; 16] = [0x0b; 16];
    const PROGRAM: [u8; 16] = [0xa1; 16];
    /// 2024-03-01 00:00:00 UTC, in nanoseconds.
    const MARCH_NS: i64 = 1_709_251_200_000_000_000;

    /// A file that says the machine started at `MARCH_NS`, and that a
    /// thousand million ticks later it was two seconds after.
    fn timesync() -> Vec<u8> {
        let mut out = 0xbbb0u16.to_le_bytes().to_vec();
        out.extend(48u16.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(BOOT);
        out.extend(1u32.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(MARCH_NS.to_le_bytes());
        out.extend([0u8; 8]);
        out.extend(0x0020_7354u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(1_000_000_000u64.to_le_bytes());
        out.extend((MARCH_NS + 2_000_000_000).to_le_bytes());
        out.extend([0u8; 8]);
        out
    }

    /// A program's file of wordings: two of them, and its path.
    fn uuidtext() -> Vec<u8> {
        let first = b"%{public}s took %d ms\0";
        let second = b"gone: %@\0";
        let third = b"DaemonInitStarted\0";
        let mut out = 0x6677_8899u32.to_le_bytes().to_vec();
        out.extend(2u32.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(3u32.to_le_bytes());
        out.extend(0x100u32.to_le_bytes());
        out.extend((first.len() as u32).to_le_bytes());
        out.extend(0x900u32.to_le_bytes());
        out.extend((second.len() as u32).to_le_bytes());
        out.extend(0xa00u32.to_le_bytes());
        out.extend((third.len() as u32).to_le_bytes());
        out.extend(first);
        out.extend(second);
        out.extend(third);
        out.extend(b"/Applications/Editor.app/Contents/MacOS/Editor\0");
        out
    }

    /// One record: its level, its flags, where its wording is, how many
    /// ticks after the chunk's start, and what it carries.
    fn record(level: u8, flags: u16, location: u32, after: u32, data: &[u8]) -> Vec<u8> {
        record_of(4, level, flags, location, after, data)
    }

    /// A record of any kind: 4 is a log, 6 a signpost.
    fn record_of(
        kind: u8,
        level: u8,
        flags: u16,
        location: u32,
        after: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![kind, level];
        out.extend(flags.to_le_bytes());
        out.extend(location.to_le_bytes());
        out.extend(77u64.to_le_bytes());
        out.extend(after.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend((data.len() as u16).to_le_bytes());
        out.extend(data);
        out.resize(out.len().div_ceil(8) * 8, 0);
        out
    }

    /// A trace file of one process and two records, its chunk set
    /// wrapped as `wrap` wraps it.
    fn trace(wrap: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        trace_with(wrap, &[])
    }

    /// The same file with more chunks after the one of records.
    fn trace_with(wrap: &dyn Fn(&[u8]) -> Vec<u8>, more: &[u8]) -> Vec<u8> {
        trace_kept(wrap, more, None)
    }

    /// The same file, whose first record says for how many days it is to
    /// be kept where `days` is given.
    fn trace_kept(wrap: &dyn Fn(&[u8]) -> Vec<u8>, more: &[u8], days: Option<u8>) -> Vec<u8> {
        let mut header = vec![0u8; 40];
        header.extend(0x6102u32.to_le_bytes());
        header.extend(24u32.to_le_bytes());
        header.extend(BOOT);
        header.extend([0u8; 8]);

        let names = b"com.example.editor\0sync\0";
        let mut catalog = 16u16.to_le_bytes().to_vec();
        catalog.extend((16 + names.len() as u16).to_le_bytes());
        catalog.extend(1u16.to_le_bytes());
        catalog.extend([0u8; 18]);
        catalog.extend(PROGRAM);
        catalog.extend(names);
        catalog.extend(1u16.to_le_bytes());
        catalog.extend(0u16.to_le_bytes());
        catalog.extend(0u16.to_le_bytes());
        catalog.extend(0xffffu16.to_le_bytes());
        catalog.extend(500u64.to_le_bytes());
        catalog.extend(9u32.to_le_bytes());
        catalog.extend(4321u32.to_le_bytes());
        catalog.extend(501u32.to_le_bytes());
        catalog.extend([0u8; 12]);
        catalog.extend(1u32.to_le_bytes());
        catalog.extend(0u32.to_le_bytes());
        catalog.extend(7u16.to_le_bytes());
        catalog.extend(0u16.to_le_bytes());
        catalog.extend(19u16.to_le_bytes());

        // The first: a text and a number, filed under a subsystem.
        let mut said = 0x1234u32.to_le_bytes().to_vec();
        said.extend(7u16.to_le_bytes());
        said.extend(days);
        said.extend([0, 2, 0x22, 4, 0, 0, 5, 0, 0x00, 4]);
        said.extend(12i32.to_le_bytes());
        said.extend(b"sync\0");
        // The second: an object the system did not keep.
        let mut kept_back = 0x1238u32.to_le_bytes().to_vec();
        kept_back.extend([0, 1, 0x41, 4, 0, 0, 0, 0]);
        let flags = if days.is_some() { 0x0602 } else { 0x0202 };
        let mut records = record(0x10, flags, 0x100, 500_000_000, &said);
        records.extend(record(0x00, 0x0002, 0x900, 1_500_000_000, &kept_back));

        let mut out = chunk(0x1000, &header);
        out.extend(chunk(0x600b, &catalog));
        let mut inner = firehose(&records);
        inner.extend(more);
        out.extend(chunk(0x600d, &wrap(&inner)));
        out
    }

    /// A chunk of records of the one process.
    fn firehose(records: &[u8]) -> Vec<u8> {
        let mut firehose = 500u64.to_le_bytes().to_vec();
        firehose.extend(9u32.to_le_bytes());
        firehose.extend([0u8; 4]);
        firehose.extend((16 + records.len() as u16).to_le_bytes());
        firehose.extend(0x1000u16.to_le_bytes());
        firehose.extend([0u8; 4]);
        firehose.extend(0u64.to_le_bytes());
        firehose.extend(records);
        chunk(0x6001, &firehose)
    }

    fn plain(inner: &[u8]) -> Vec<u8> {
        let mut out = b"bv4-".to_vec();
        out.extend((inner.len() as u32).to_le_bytes());
        out.extend(inner);
        out
    }

    /// LZ4 of the simplest kind: everything as it is, and no matches.
    fn packed(inner: &[u8]) -> Vec<u8> {
        let mut block = vec![0xf0];
        let mut left = inner.len() - 15;
        while left >= 255 {
            block.push(255);
            left -= 255;
        }
        block.push(left as u8);
        block.extend(inner);
        let mut out = b"bv41".to_vec();
        out.extend((inner.len() as u32).to_le_bytes());
        out.extend((block.len() as u32).to_le_bytes());
        out.extend(block);
        out.extend(b"bv4$");
        out
    }

    fn sources(trace: Vec<u8>) -> Vec<SourceFile> {
        const DIAGNOSTICS: &str = "/private/var/db/diagnostics";
        vec![
            SourceFile::from_bytes(
                format!("{DIAGNOSTICS}/Persist/0000000000000001.tracev3"),
                trace,
            ),
            SourceFile::from_bytes(
                format!("{DIAGNOSTICS}/timesync/0000000000000001.timesync"),
                timesync(),
            ),
            SourceFile::from_bytes(
                format!("/private/var/db/uuidtext/A1/{}", "A1".repeat(15)),
                uuidtext(),
            ),
        ]
    }

    /// A program's account of its state: what kind, the two names for
    /// what reads it, its title, and the data.
    fn state_chunk(kind: u32, library: &str, of_type: &str, data: &[u8]) -> Vec<u8> {
        let name = |text: &str| {
            let mut field = text.as_bytes().to_vec();
            field.resize(64, 0);
            field
        };
        let mut body = 500u64.to_le_bytes().to_vec();
        body.extend(9u32.to_le_bytes());
        body.extend([0u8; 4]);
        body.extend(2_500_000_000u64.to_le_bytes());
        body.extend(0x8000_0000_0000_0042u64.to_le_bytes());
        body.extend(PROGRAM);
        body.extend(kind.to_le_bytes());
        body.extend((data.len() as u32).to_le_bytes());
        body.extend(name(library));
        body.extend(name(of_type));
        body.extend(name("Editor settings"));
        body.extend(data);
        chunk(0x6003, &body)
    }

    #[test]
    fn a_state_is_given_with_what_the_program_gave() {
        use crate::plist::build::{binary, dict, text};
        let mut more = state_chunk(1, "", "", &binary(&dict(&[("mode", text("quiet"))])));
        more.extend(state_chunk(3, "EditorKit", "EditorState", &[1, 2, 3]));
        let entries = UnifiedLog
            .parse(&sources(trace_with(&plain, &more)))
            .unwrap();
        crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let listed = &entries[2];
        assert_eq!(listed["event_type"], "state");
        assert_eq!(listed["message"], "Editor settings");
        assert_eq!(listed["activity_id"], 0x42);
        assert_eq!(
            listed["state"],
            json!({"kind": "plist", "values": {"mode": "quiet"}})
        );
        // A kind of the program's own is given as it is, with what the
        // program named to read it.
        assert_eq!(
            entries[3]["state"],
            json!({
                "kind": "custom",
                "decoder_library": "EditorKit",
                "decoder_type": "EditorState",
                "data": "AQID",
            })
        );
        assert!(entries[0]["state"].is_null());
    }

    #[test]
    fn a_value_of_a_kind_a_program_names_is_written_as_the_system_writes_it() {
        let n = |value: u32| Item::Number(value.to_le_bytes().to_vec());
        let b = |bytes: &[u8]| Item::Bytes(bytes.to_vec());
        assert_eq!(
            rendered(
                "event: %{mdns:addrmv}d type: %{mdns:rrtype}d expired: %{mdns:yesno}d",
                &[n(1), n(28), n(0)]
            ),
            "event: add type: AAAA expired: no"
        );
        assert_eq!(
            rendered("%{mdns:rrtype}d %{mdns:rrtype}d", &[n(65), n(999)]),
            "HTTPS 999"
        );
        assert_eq!(
            rendered(
                "%{mdns:protocol}d %{mdns:nreason}d %{mdns:acceptable}d",
                &[n(1), n(3), n(1)]
            ),
            "UDP query-suppressed acceptable"
        );
        assert_eq!(
            rendered("%{mdns:gaiopts}X", &[n(0xc)]),
            "0xC {in-app-browser, use-failover}"
        );
        assert_eq!(
            rendered(
                "%{network:tcp_state}d %{network:tcp_flags}x",
                &[n(2), n(0xc2)]
            ),
            "SYN_SENT [SEC]"
        );
        assert_eq!(rendered("%{network:tcp_flags}x", &[n(0x11)]), "[F.]");
        assert_eq!(
            rendered("%{odtypes:ODError}d %{odtypes:ODError}d", &[n(2000), n(7)]),
            "ODErrorNodeUnknownName 7"
        );
        assert_eq!(
            rendered("%{public, location:CLClientAuthorizationStatus}d", &[n(3)]),
            "\"AuthorizedAlways\""
        );
        assert_eq!(
            rendered("%{public, location:IOMessage}lld", &[n(0xe000_0280)]),
            "\"SystemWillSleep\""
        );
        assert_eq!(
            rendered(
                "%{public, network:in_addr}.4P %{public, network:in6_addr}.16P",
                &[
                    b(&[224, 0, 0, 251]),
                    b(&[0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb])
                ]
            ),
            "224.0.0.251 ff02::fb"
        );
        assert_eq!(
            rendered(
                "%{mdns:dns.counts}.8P %{mdns:dns.idflags}.4P",
                &[b(&[0, 1, 0, 2, 0, 0, 0, 0]), b(&[0xf0, 0x3b, 0x81, 0x80])]
            ),
            "1/2/0/0 id: 0xF03B (61499), flags: 0x8180 (R/Query, RD, RA, NoError)"
        );
        assert_eq!(
            rendered(
                "%{public,mdns:dnshdr}.12P",
                &[b(&[0x44, 0x4d, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0])]
            ),
            "id: 0x444D (17485), flags: 0x8180 (R/Query, RD, RA, NoError), counts: 1/2/0/0"
        );
        // What is hidden behind a hash is the hash, whatever kind it was.
        assert_eq!(
            rendered(
                "%{private, mask.hash, mdnsresponder:ip_addr}.16P %{private, mask.hash, mdns:rrtype}d",
                &[b(&[1u8; 16]), n(1)]
            ),
            "<mask.hash: 'AQEBAQEBAQEBAQEBAQEBAQ=='> 1"
        );
        // The same header's fields logged as numbers.
        assert_eq!(
            rendered(
                "%{mdns:dns.idflags}08X, counts: %{mdns:dns.counts}016llX",
                &[
                    n(0xF523_0100),
                    Item::Number(0x0001_0000_0001_0000u64.to_le_bytes().to_vec())
                ]
            ),
            "id: 0xF523 (62755), flags: 0x0100 (Q/Query, RD, NoError), counts: 1/0/1/0"
        );
        assert_eq!(
            rendered("%{public, location:SqliteResult}.*P", &[b(&[0, 0, 0, 0])]),
            "\"SQLITE_OK\""
        );
        assert_eq!(
            rendered(
                "%{public, mdnsresponder:domain_name}.*P %{public, mdnsresponder:mac_addr}.6P",
                &[
                    b(b"\x05_http\x04_tcp\x05local\x00"),
                    b(&[0xa8, 0x20, 0x66, 0x01, 0x02, 0x03])
                ]
            ),
            "_http._tcp.local. a8:20:66:01:02:03"
        );
        // A signpost's annotation is given as the value alone. The
        // system's `log show` wraps it in markers for the tools that read
        // signposts, which the comparison with it takes off.
        assert_eq!(
            rendered(
                "%{public, signpost.description:begin_time}llu seed=%{public, name=seed}d",
                &[Item::Number(16789189549000u64.to_le_bytes().to_vec()), n(7)]
            ),
            "16789189549000 seed=7"
        );
        // A kind not known is written as it was.
        assert_eq!(rendered("%{other:thing}d", &[n(5)]), "5");
        assert_eq!(
            ipv6_text(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            "2001:db8::1"
        );
        assert_eq!(ipv6_text(&[0; 16]), "::");
    }

    #[test]
    fn a_signpost_is_given_with_its_name_and_scope() {
        // A process signpost begun, named by a wording of its own, with
        // a value the system did not keep.
        let mut data = 0x1240u32.to_le_bytes().to_vec();
        data.extend(0x1122u64.to_le_bytes());
        data.extend(0xa00u32.to_le_bytes());
        data.extend([0, 1, 0x41, 4, 0, 0, 0, 0]);
        let begun = record_of(6, 0x41, 0x8002, 0x900, 3_000_000_000, &data);
        // A system signpost event with no name.
        let mut plain_data = 0x1244u32.to_le_bytes().to_vec();
        plain_data.extend(0x1123u64.to_le_bytes());
        plain_data.extend([0, 1, 0x41, 4, 0, 0, 0, 0]);
        let mut records = begun;
        records.extend(record_of(
            6,
            0x80,
            0x0002,
            0x900,
            3_500_000_000,
            &plain_data,
        ));
        let entries = UnifiedLog
            .parse(&sources(trace_with(&plain, &firehose(&records))))
            .unwrap();
        crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &entries);
        assert_eq!(entries.len(), 4, "{entries:#?}");
        let begun = &entries[2];
        assert_eq!(begun["event_type"], "signpost");
        assert_eq!(
            (
                &begun["level"],
                &begun["signpost_scope"],
                &begun["signpost_id"]
            ),
            (&json!("begin"), &json!("process"), &json!(0x1122))
        );
        assert_eq!(begun["signpost_name"], "DaemonInitStarted");
        assert_eq!(begun["message"], "gone: <private>");
        let event = &entries[3];
        assert_eq!(
            (
                &event["level"],
                &event["signpost_scope"],
                &event["signpost_name"]
            ),
            (&json!("event"), &json!("system"), &Value::Null)
        );
        // A log has neither.
        assert!(entries[0]["signpost_scope"].is_null() && entries[0]["signpost_name"].is_null());
    }

    #[test]
    fn a_text_the_system_cut_short_is_given_as_far_as_it_goes() {
        // The length says five with the mark of a cut, and five are there.
        let mut cut = vec![0, 1, 0x22, 4, 0, 0, 0x05, 0x80];
        cut.extend(b"synce");
        assert_eq!(
            rendered("%{public}s", &items(&cut, &[], 0)),
            "synce<\u{2026}>"
        );
        // A length past the end with no such mark is no text.
        let mut short = vec![0, 1, 0x22, 4, 0, 0, 0x09, 0x00];
        short.extend(b"sync\0");
        assert_eq!(rendered("%{public}s", &items(&short, &[], 0)), "<private>");
    }

    #[test]
    fn a_record_is_given_with_its_wording_filled_in_and_its_time() {
        for wrap in [&plain as &dyn Fn(&[u8]) -> Vec<u8>, &packed] {
            let entries = UnifiedLog.parse(&sources(trace(wrap))).unwrap();
            crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &entries);
            assert_eq!(entries.len(), 2);
            let first = &entries[0];
            assert_eq!(first["store"], "Persist");
            assert_eq!(first["event_type"], "log");
            assert_eq!(first["level"], "Error");
            assert_eq!(first["message"], "sync took 12 ms");
            assert_eq!(first["format"], "%{public}s took %d ms");
            assert_eq!(first["pid"], 4321);
            assert_eq!(first["user_id"], 501);
            assert_eq!(first["thread_id"], 77);
            assert_eq!(first["subsystem"], "com.example.editor");
            assert_eq!(first["category"], "sync");
            let editor = "/Applications/Editor.app/Contents/MacOS/Editor";
            assert_eq!(first["process"], editor);
            assert_eq!(first["sender"], editor);
            assert_eq!(
                first["process_uuid"],
                "A1A1A1A1-A1A1-A1A1-A1A1-A1A1A1A1A1A1"
            );
            assert_eq!(first["boot_uuid"], "0B0B0B0B-0B0B-0B0B-0B0B-0B0B0B0B0B0B");
            assert_eq!(first["mach_time"], 500_000_000);
            // Before the first moment both counts are known: from when
            // the machine started.
            assert_eq!(first["time"], MARCH_NS / 1_000_000 + 500);
            // After it: from that moment.
            let second = &entries[1];
            assert_eq!(second["time"], MARCH_NS / 1_000_000 + 2500);
            assert_eq!(second["level"], "Default");
            assert_eq!(second["message"], "gone: <private>");
            assert_eq!(second["subsystem"], Value::Null);
        }
    }

    #[test]
    fn how_long_a_record_was_to_be_kept_is_given_where_the_record_says() {
        let plainly = UnifiedLog.parse(&sources(trace(&plain))).unwrap();
        let kept = UnifiedLog
            .parse(&sources(trace_kept(&plain, &[], Some(8))))
            .unwrap();
        crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &kept);
        assert_eq!(kept[0]["time_to_live_days"], 8);
        // The rest of the record is read as it was without it.
        assert_eq!(kept[0]["message"], plainly[0]["message"]);
        assert_eq!(kept[0]["subsystem"], plainly[0]["subsystem"]);
        assert_eq!(kept[0]["category"], plainly[0]["category"]);
        // A record that does not say is given none.
        assert_eq!(kept[1]["time_to_live_days"], Value::Null);
        assert_eq!(plainly[0]["time_to_live_days"], Value::Null);
    }

    #[test]
    fn a_file_of_the_log_that_is_not_read_changes_nothing() {
        let alone = UnifiedLog.parse(&sources(trace(&plain))).unwrap();
        let mut with = sources(trace(&plain));
        with.push(SourceFile::from_bytes(
            "/private/var/db/diagnostics/version.plist",
            b"<?xml version=\"1.0\"?><plist><dict/></plist>".to_vec(),
        ));
        assert_eq!(UnifiedLog.parse(&with).unwrap(), alone);
    }

    #[test]
    fn what_cannot_be_read_is_said_and_never_a_panic() {
        // No file of wordings and no clock: the record is given, and
        // why it has no message.
        let mut alone = sources(trace(&plain));
        alone.truncate(1);
        let entries = UnifiedLog.parse(&alone).unwrap();
        crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["message"], Value::Null);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["time"], Value::Null);
        assert_eq!(entries[0]["subsystem"], "com.example.editor");

        // A chunk set compressed in a way not known.
        let odd = trace(&|inner| {
            let mut out = b"zzzz".to_vec();
            out.extend(inner);
            out
        });
        let entries = UnifiedLog.parse(&sources(odd)).unwrap();
        crate::assert_declared_fields("unified_log", UnifiedLog.fields(), &entries);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["message"], Value::Null);

        // Cut anywhere, and with any byte of it made wild.
        let whole = trace(&plain);
        for cut in (0..whole.len()).step_by(7) {
            let _ = UnifiedLog.parse(&sources(whole[..cut].to_vec()));
        }
        for at in 0..whole.len() {
            for value in [0x00, 0x7f, 0xff] {
                let mut wild = whole.clone();
                wild[at] = value;
                let _ = UnifiedLog.parse(&sources(wild));
            }
        }
        let squeezed = trace(&packed);
        for at in 0..squeezed.len() {
            let mut wild = squeezed.clone();
            wild[at] = 0xff;
            let _ = UnifiedLog.parse(&sources(wild));
        }
        for at in (0..uuidtext().len()).step_by(3) {
            let mut all = sources(whole.clone());
            let mut wild = uuidtext();
            wild[at] = 0xff;
            all[2] = SourceFile::from_bytes(all[2].original_path.clone(), wild);
            let _ = UnifiedLog.parse(&all);
        }
        for at in 0..timesync().len() {
            let mut all = sources(whole.clone());
            let mut wild = timesync();
            wild[at] = 0xff;
            all[1] = SourceFile::from_bytes(all[1].original_path.clone(), wild);
            let _ = UnifiedLog.parse(&all);
        }
    }

    #[test]
    fn lz4_is_decoded_and_what_is_damaged_refused() {
        // "abcabcabcabc": three literals, then a match of nine from three
        // back.
        let block = [0x35, b'a', b'b', b'c', 0x03, 0x00];
        assert_eq!(lz4(&block, 12).as_deref(), Some(&b"abcabcabcabc"[..]));
        assert_eq!(lz4(&[0x35, b'a', b'b', b'c', 0x09, 0x00], 12), None);
        assert_eq!(lz4(&[0xf0], 12), None);
    }

    /// How fast the logs in a folder are read, and a number that is the
    /// same only if every entry is the same and in the same order.
    /// `FS_LOGS` is a folder holding `diagnostics` and `uuidtext`;
    /// `FS_LOG_STAGE` is `parse`, `words` (put into words as well),
    /// `packed` (and compressed) or `same` (the number).
    #[test]
    #[ignore]
    fn real() {
        use std::hash::Hasher;
        use std::io::Write;

        let mut folders = vec![std::path::PathBuf::from(std::env::var("FS_LOGS").unwrap())];
        let mut sources = Vec::new();
        while let Some(folder) = folders.pop() {
            for item in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                let path = item.path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    sources.push(SourceFile::new(path.to_string_lossy(), &path));
                }
            }
        }
        sources.sort_by(|one, other| one.original_path.cmp(&other.original_path));
        let stage = std::env::var("FS_LOG_STAGE").unwrap();
        let mut entries = 0u64;
        let mut bytes = 0u64;
        let mut line = Vec::new();
        let mut number = std::collections::hash_map::DefaultHasher::new();
        let mut packer =
            flate2::write::DeflateEncoder::new(std::io::sink(), flate2::Compression::new(6));
        let started = std::time::Instant::now();
        let threads = std::env::var("FS_LOG_THREADS").ok();
        if let Some(threads) = threads.and_then(|count| count.parse::<usize>().ok()) {
            // Read, worded and compressed side by side, with the number of
            // what each part gave, taken in order.
            let logs = UnifiedLog.apart(&sources).unwrap().unwrap();
            let next = std::sync::atomic::AtomicUsize::new(0);
            let done = Mutex::new(Vec::new());
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| {
                        let mut worker = logs.worker();
                        loop {
                            let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if index >= logs.parts() {
                                break;
                            }
                            let mut packer = flate2::write::DeflateEncoder::new(
                                Vec::new(),
                                flate2::Compression::new(6),
                            );
                            let mut line = Vec::new();
                            worker
                                .part(index, &mut |entry| {
                                    serde_json::to_writer(&mut line, &entry).unwrap();
                                    line.push(b'\n');
                                    if line.len() > 1 << 20 {
                                        packer.write_all(&line).unwrap();
                                        line.clear();
                                    }
                                    Ok(())
                                })
                                .unwrap();
                            packer.write_all(&line).unwrap();
                            done.lock().unwrap().push((index, packer.finish().unwrap()));
                        }
                    });
                }
            });
            let took = started.elapsed();
            let mut done = done.into_inner().unwrap();
            done.sort();
            let most = done.iter().map(|(_, part)| part.len()).max();
            let packed: usize = done.iter().map(|(_, part)| part.len()).sum();
            // The same pieces as one thread's are cut into.
            for (_, part) in &done {
                let mut reader = std::io::BufReader::with_capacity(
                    1 << 20,
                    flate2::read::DeflateDecoder::new(part.as_slice()),
                );
                while std::io::BufRead::read_until(&mut reader, b'\n', &mut line).unwrap() > 0 {
                    entries += 1;
                    if line.len() > 1 << 20 {
                        bytes += line.len() as u64;
                        number.write(&line);
                        line.clear();
                    }
                }
            }
            number.write(&line);
            println!(
                "{threads} threads: {entries} entries, {} bytes, {took:?}, {:x}; \
                 {} parts, packed {packed}, the largest {most:?}",
                bytes + line.len() as u64,
                number.finish(),
                done.len()
            );
            return;
        }
        let said = UnifiedLog
            .parse_each(&sources, &mut |entry| {
                entries += 1;
                if stage == "parse" {
                    return Ok(());
                }
                serde_json::to_writer(&mut line, &entry).unwrap();
                line.push(b'\n');
                if line.len() > 1 << 20 {
                    bytes += line.len() as u64;
                    match stage.as_str() {
                        "packed" => packer.write_all(&line).unwrap(),
                        "same" => number.write(&line),
                        _ => {}
                    }
                    line.clear();
                }
                Ok(())
            })
            .unwrap();
        number.write(&line);
        println!(
            "{stage}: {entries} entries, {} bytes, {:?}, {:x}",
            bytes + line.len() as u64,
            started.elapsed(),
            number.finish()
        );
        let mut counts: Vec<_> = said["records"].as_object().unwrap().iter().collect();
        counts.sort_by_key(|(name, _)| name.to_string());
        println!("{counts:?}");
    }
}
