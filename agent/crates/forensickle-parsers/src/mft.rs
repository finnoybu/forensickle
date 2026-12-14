//! Every file and folder an NTFS volume knows of, from its Master File
//! Table.
//!
//! NTFS keeps one record for each file and folder in a file of its own,
//! `$MFT`. A record holds the file's names, its two sets of timestamps, its
//! size, where its contents are, and, for a small file, the contents
//! themselves. When a file is deleted its record is marked free and left as
//! it was until another file needs it, so the table also describes files
//! that are gone.
//!
//! What it is not: the files' contents, nor a history. A record says how
//! the file is now, or how it was when it was deleted. The change journal
//! (`usn_journal_system`, `usn_journal_data`) is what says what happened to it and when.
//!
//! One entry for each name a file has (a file with two hard links is two
//! entries), and one more for each of its alternate data streams:
//!   source            the `$MFT` the entry was read from
//!   entry             the record's number in the table
//!   sequence          how many times the record has been reused. Together
//!                     with `entry` it identifies a file for good
//!   in_use            false for the record of a deleted file
//!   is_directory
//!   parent_entry, parent_sequence   the folder this name is in
//!   parent_path       that folder's path, on the drive the table is from.
//!                     Where a folder on the way is no longer in the table
//!                     the path starts `\PathUnknown\Directory with ID
//!                     0x<entry>-<sequence>`
//!   name              the name; for a stream, `name:stream`
//!   path              `parent_path` and `name` together
//!   extension         of the name, or of the stream's
//!   name_type         posix, windows or dos_windows. A file's short
//!                     (DOS) name is not given an entry of its own
//!   is_ads            true for an alternate data stream's entry
//!   has_ads           true if the file has alternate data streams. False on
//!                     a stream's own entry
//!   size              the size of the contents in bytes: the stream's for
//!                     a stream, 0 for a folder
//!   created, modified, record_changed, accessed
//!                     the times in the record's standard information,
//!                     UTC epoch ms. These are the ones Windows shows, and
//!                     the ones a program can set to whatever it likes
//!   fn_created, fn_modified, fn_record_changed, fn_accessed
//!                     the times kept with this name, which Windows itself
//!                     sets when the name is made, moved or renamed
//!   created_before_name
//!                     true if `created` is earlier than `fn_created`: the
//!                     file says it was created before Windows put it here
//!                     under this name. A program that sets a creation time
//!                     backwards leaves this, and so does every installer
//!                     and archive tool that gives a file back its original
//!                     date, so a machine has a great many. It is something
//!                     to filter by with other signs, and proof of nothing
//!   usec_zeros        true if `created` or `modified` falls on a whole
//!                     second, which tools that set times tend to leave
//!   copied            true if `modified` is earlier than `created`, as on
//!                     a copy, which keeps the original's modified time
//!   attributes        the file's attributes in words (hidden, system,
//!                     archive and so on)
//!   si_flags          the same, as the number stored
//!   security_id       which of the volume's security descriptors applies
//!   usn               the file's last entry in the change journal
//!   lsn               the record's last entry in the volume's log
//!   reference_count   how many names the file has, short names apart
//!   object_id         the identifier Windows gave the file, if it did:
//!                     what a shortcut uses to follow a file that moved
//!   reparse_target    where a symbolic link or junction points
//!   logged_stream     the name of the record's logged stream, if it has
//!                     one (`$EFS` for an encrypted file, `$TXF_DATA`)
//!   zone_id_contents  for a `Zone.Identifier` stream kept in the record,
//!                     its text: the zone a download came from and, on
//!                     current Windows, the address it came from
//!   fn_attribute_id, other_attribute_id
//!                     the numbers of the name and of the contents among
//!                     the record's attributes
//!   error             what in the record could not be read; the rest of
//!                     the record is still reported
//!
//! Timestamps on NTFS are kept to a ten-millionth of a second. Entries give
//! them to the millisecond, as every artifact here does; `created_before_name`
//! and `copied` are worked out from the full values.
//!
//! The table is read twice: once for the names of folders, so that every
//! path can be built, and once to report the records. A table read from a
//! running volume changes between the two, so a file made in those seconds
//! can be reported under `PathUnknown`.

use std::collections::HashMap;
use std::io::{BufReader, Read};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime;
use crate::{ParseError, Parser, SourceFile};

/// The table of the drive Windows is on, or of the other drives.
pub struct Mft(pub &'static str);

const FILE_NAME: u32 = 0x30;
const STANDARD_INFORMATION: u32 = 0x10;
const OBJECT_ID: u32 = 0x40;
const DATA: u32 = 0x80;
const REPARSE_POINT: u32 = 0xc0;
const LOGGED_UTILITY_STREAM: u32 = 0x100;
const END: u32 = 0xffff_ffff;

const IN_USE: u16 = 1;
const DIRECTORY: u16 = 2;
/// The name a file has for programs written for DOS.
const DOS: u8 = 2;
/// The root folder's record, which is its own parent.
const ROOT: (u64, u16) = (5, 5);

const FIELDS: [&str; 39] = [
    "source",
    "entry",
    "sequence",
    "in_use",
    "is_directory",
    "parent_entry",
    "parent_sequence",
    "parent_path",
    "name",
    "path",
    "extension",
    "name_type",
    "is_ads",
    "has_ads",
    "size",
    "created",
    "modified",
    "record_changed",
    "accessed",
    "fn_created",
    "fn_modified",
    "fn_record_changed",
    "fn_accessed",
    "created_before_name",
    "usec_zeros",
    "copied",
    "attributes",
    "si_flags",
    "security_id",
    "usn",
    "lsn",
    "reference_count",
    "object_id",
    "reparse_target",
    "logged_stream",
    "zone_id_contents",
    "fn_attribute_id",
    "other_attribute_id",
    "error",
];

impl Parser for Mft {
    fn artifact_id(&self) -> &'static str {
        self.0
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
            let malformed =
                |why: String| ParseError::Malformed(format!("{}: {why}", source.original_path));
            // First for the folders' names and for the records that carry
            // on another record's attributes.
            let mut folders = Folders::new();
            let mut extensions: HashMap<(u64, u16), Vec<Attribute>> = HashMap::new();
            // Folders whose name is not in their own record.
            let mut unnamed = Vec::new();
            each_record(source, &mut |record| {
                match record {
                    Slot::Record(record) if record.is_extension() => {
                        extensions
                            .entry(record.base)
                            .or_default()
                            .extend(record.attributes);
                    }
                    Slot::Record(record) if record.flags & DIRECTORY != 0 => {
                        match record.names().next() {
                            Some(name) => {
                                folders
                                    .entry(record.key())
                                    .or_insert((name.name, name.parent));
                            }
                            None => unnamed.push(record.key()),
                        }
                    }
                    _ => {}
                }
                Ok(())
            })
            .map_err(&malformed)?;
            for key in unnamed {
                let name = extensions
                    .get(&key)
                    .into_iter()
                    .flatten()
                    .filter_map(Attribute::file_name)
                    .find(|name| name.namespace != DOS);
                if let Some(name) = name {
                    folders.entry(key).or_insert((name.name, name.parent));
                }
            }

            let drive = drive_of(&source.original_path);
            let mut failed = None;
            each_record(source, &mut |record| {
                let mut record = match record {
                    Slot::Record(record) => record,
                    Slot::Damaged => {
                        totals.damaged += 1;
                        return Ok(());
                    }
                    Slot::Unused => {
                        totals.unused += 1;
                        return Ok(());
                    }
                };
                totals.records += 1;
                totals.torn_unreported += u64::from(record.torn_unreported);
                if record.is_extension() {
                    totals.extensions += 1;
                    return Ok(());
                }
                if let Some(more) = extensions.get(&record.key()) {
                    record.attributes.extend(more.iter().cloned());
                }
                for entry in entries_of(&record, &source.original_path, &drive, &folders) {
                    totals.count(&entry);
                    if let Err(error) = sink(entry) {
                        failed = Some(error);
                        return Err("the entries could not be written".to_string());
                    }
                }
                Ok(())
            })
            .map_err(|why| failed.take().unwrap_or_else(|| malformed(why)))?;
        }
        Ok(json!({
            "records": totals.records,
            "entries": totals.entries,
            "in_use": totals.in_use,
            "deleted": totals.deleted,
            "directories": totals.directories,
            "alternate_data_streams": totals.streams,
            "created_before_name": totals.created_before_name,
            "extension_records": totals.extensions,
            "damaged_records": totals.damaged,
            "unused_records": totals.unused,
            "unused_records_failing_check": totals.torn_unreported,
        }))
    }
}

#[derive(Default)]
struct Totals {
    records: u64,
    entries: u64,
    in_use: u64,
    deleted: u64,
    directories: u64,
    streams: u64,
    created_before_name: u64,
    extensions: u64,
    damaged: u64,
    unused: u64,
    /// Records with no flags that have a sector without the check value.
    torn_unreported: u64,
}

impl Totals {
    fn count(&mut self, entry: &Value) {
        self.entries += 1;
        if entry["is_ads"] == true {
            self.streams += 1;
            return;
        }
        if entry["in_use"] == true {
            self.in_use += 1;
        } else {
            self.deleted += 1;
        }
        self.directories += u64::from(entry["is_directory"] == true);
        self.created_before_name += u64::from(entry["created_before_name"] == true);
    }
}

/// `C:` for `C:\$MFT`. Empty where the table's path does not start with a
/// drive.
fn drive_of(path: &str) -> String {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        path[..2].to_string()
    } else {
        String::new()
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// A reference to a record: its number in 48 bits, its sequence in 16.
fn reference(value: u64) -> (u64, u16) {
    (value & 0xffff_ffff_ffff, (value >> 48) as u16)
}

/// Each folder's name and the folder it is in, by what other records call
/// it.
type Folders = HashMap<(u64, u16), (String, (u64, u16))>;

/// What is at one record's place in the table.
enum Slot {
    Record(Record),
    /// Marked by NTFS as damaged.
    Damaged,
    /// Never used: no record has been written here.
    Unused,
}

struct Record {
    entry: u64,
    sequence: u16,
    flags: u16,
    lsn: u64,
    /// The record this one carries on from; zero for a record of its own.
    base: (u64, u16),
    attributes: Vec<Attribute>,
    errors: Vec<String>,
    /// True for a record not in use with a sector that lacks the check
    /// value: counted, and not reported on the entry (see `record`).
    torn_unreported: bool,
}

#[derive(Clone)]
struct Attribute {
    kind: u32,
    id: u16,
    name: String,
    resident: bool,
    /// What a resident attribute holds.
    content: Vec<u8>,
    /// For one that is not resident: where this part of it starts, in
    /// clusters, and the length of the whole.
    first_cluster: u64,
    size: u64,
}

struct Name {
    parent: (u64, u16),
    created: u64,
    modified: u64,
    record_changed: u64,
    accessed: u64,
    size: u64,
    namespace: u8,
    name: String,
    id: u16,
}

impl Attribute {
    fn file_name(&self) -> Option<Name> {
        if self.kind != FILE_NAME {
            return None;
        }
        let content = &self.content;
        let length = usize::from(*content.get(64)?);
        Some(Name {
            parent: reference(u64_at(content, 0)?),
            created: u64_at(content, 8)?,
            modified: u64_at(content, 16)?,
            record_changed: u64_at(content, 24)?,
            accessed: u64_at(content, 32)?,
            size: u64_at(content, 48)?,
            namespace: *content.get(65)?,
            name: utf16(content.get(66..66 + length * 2)?),
            id: self.id,
        })
    }

    /// The length of what the attribute holds.
    fn length(&self) -> u64 {
        if self.resident {
            self.content.len() as u64
        } else {
            self.size
        }
    }
}

impl Record {
    fn is_extension(&self) -> bool {
        self.base.0 > 0 && self.base.1 > 0
    }

    /// What other records call this one. Deleting a file adds one to its
    /// record's sequence, and what refers to the file still has the old.
    fn key(&self) -> (u64, u16) {
        if self.flags & IN_USE != 0 {
            (self.entry, self.sequence)
        } else {
            (self.entry, self.sequence.wrapping_sub(1))
        }
    }

    /// The record's names, short names apart.
    fn names(&self) -> impl Iterator<Item = Name> + '_ {
        self.attributes
            .iter()
            .filter_map(Attribute::file_name)
            .filter(|name| name.namespace != DOS)
    }

    fn first(&self, kind: u32) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.kind == kind)
    }
}

/// Reads every record of a table in order.
fn each_record(
    source: &SourceFile,
    each: &mut dyn FnMut(Slot) -> Result<(), String>,
) -> Result<(), String> {
    let mut reader = BufReader::with_capacity(
        1 << 20,
        source.open().map_err(|e| format!("cannot be read: {e}"))?,
    );
    let mut head = [0u8; 0x20];
    let got = fill(&mut reader, &mut head).map_err(|e| format!("cannot be read: {e}"))?;
    if got < head.len() || &head[..4] != b"FILE" {
        return Err("not a Master File Table: it does not start with a file record".into());
    }
    // 1,024 bytes as a rule; 4,096 on disks with sectors of that size.
    let size = u32::from_le_bytes([head[0x1c], head[0x1d], head[0x1e], head[0x1f]]) as usize;
    if !(0x100..=0x10000).contains(&size) || !size.is_power_of_two() {
        return Err(format!("its first record gives a record size of {size}"));
    }
    let mut block = vec![0u8; size];
    block[..head.len()].copy_from_slice(&head);
    let mut got = head.len()
        + fill(&mut reader, &mut block[head.len()..])
            .map_err(|e| format!("cannot be read: {e}"))?;
    let mut index = 0u64;
    while got > 0 {
        // A last record cut short is read as far as it goes.
        block[got..].fill(0);
        each(record(&mut block, index))?;
        index += 1;
        got = fill(&mut reader, &mut block).map_err(|e| format!("cannot be read: {e}"))?;
    }
    Ok(())
}

/// Reads until `buffer` is full or there is no more.
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buffer.len() {
        match reader.read(&mut buffer[total..])? {
            0 => break,
            more => total += more,
        }
    }
    Ok(total)
}

/// One record, from the bytes at its place in the table. `index` is that
/// place, counted in records.
fn record(block: &mut [u8], index: u64) -> Slot {
    match &block[..4] {
        b"FILE" => {}
        b"BAAD" => return Slot::Damaged,
        _ => return Slot::Unused,
    }
    let mut errors = Vec::new();
    let mut torn_unreported = false;
    let word = |block: &[u8], at: usize| u16_at(block, at).unwrap_or(0);
    let flags = word(block, 0x16);

    // The last two bytes of each sector are kept in a list near the start
    // of the record, and a check value put in their place: a record only
    // partly written to disk is told by a sector that lacks it.
    let (list, count) = (usize::from(word(block, 4)), usize::from(word(block, 6)));
    if count < 1 || list + count * 2 > block.len() {
        errors.push("the list of sector ends does not fit in the record".to_string());
    } else {
        let check = [block[list], block[list + 1]];
        for sector in 1..count {
            let at = sector * 512 - 2;
            if at + 2 > block.len() {
                break;
            }
            if block[at..at + 2] != check {
                // A record with no flags (a deleted file's, or one never
                // given to a file) is not reported on its entry: whether
                // such records always carry the check value has not been
                // shown on enough volumes, and a volume has a great many
                // of them. They are counted in the summary
                // (`unused_records_failing_check`), so that a table read
                // from a real volume says which it is.
                if flags != 0 {
                    errors.push(format!(
                        "sector {sector} of the record was not written whole"
                    ));
                } else {
                    torn_unreported = true;
                }
            }
            let saved = [block[list + sector * 2], block[list + sector * 2 + 1]];
            block[at..at + 2].copy_from_slice(&saved);
        }
    }

    let block = &*block;
    // Records since Windows XP give their own number; older ones are known
    // by their place.
    let entry = if list >= 0x30 {
        u64::from(u32_at(block, 0x2c).unwrap_or(0))
    } else {
        index
    };
    let allocated = u32_at(block, 0x1c).unwrap_or(0) as usize;
    let end = if allocated > 0 && allocated <= block.len() {
        allocated
    } else {
        block.len()
    };
    let used = match u32_at(block, 0x18).unwrap_or(0) as usize {
        used if used > 0 && used <= end => used,
        _ => end,
    };
    let mut attributes = Vec::new();
    let mut at = usize::from(word(block, 0x14));
    if at < 0x28 || at > end {
        errors.push("the first attribute is outside the record".to_string());
        at = end;
    }
    while at + 8 <= end {
        let kind = u32_at(block, at).unwrap_or(END);
        let size = u32_at(block, at + 4).unwrap_or(0) as usize;
        if size == 0 || kind == END {
            break;
        }
        // A deleted record can say less of it is used than still holds
        // attributes, so they are read on to the end; there, whatever does
        // not look like one ends the list without comment.
        if size < 0x18 || size > end - at {
            if at < used {
                errors.push(format!(
                    "the attribute at {at:#x} gives its size as {size:#x}"
                ));
            }
            break;
        }
        match attribute(&block[at..at + size], kind) {
            Some(attribute) => attributes.push(attribute),
            None if at < used => errors.push(format!(
                "the attribute of type {kind:#x} at {at:#x} could not be read"
            )),
            None => break,
        }
        at += size;
    }
    Slot::Record(Record {
        entry,
        sequence: word(block, 0x10),
        flags,
        lsn: u64_at(block, 8).unwrap_or(0),
        base: reference(u64_at(block, 0x20).unwrap_or(0)),
        attributes,
        errors,
        torn_unreported,
    })
}

fn attribute(raw: &[u8], kind: u32) -> Option<Attribute> {
    let resident = *raw.get(8)? == 0;
    let name_length = usize::from(*raw.get(9)?);
    let name_at = usize::from(u16_at(raw, 10)?);
    let name = if name_length == 0 {
        String::new()
    } else {
        utf16(raw.get(name_at..name_at + name_length * 2)?)
    };
    let mut attribute = Attribute {
        kind,
        id: u16_at(raw, 14)?,
        name,
        resident,
        content: Vec::new(),
        first_cluster: 0,
        size: 0,
    };
    if resident {
        let length = u32_at(raw, 16)? as usize;
        let at = usize::from(u16_at(raw, 20)?);
        attribute.content = raw.get(at..at.checked_add(length)?)?.to_vec();
    } else {
        attribute.first_cluster = u64_at(raw, 16)?;
        attribute.size = u64_at(raw, 48)?;
    }
    Some(attribute)
}

/// The entries one record gives: one for each name, and after each, one for
/// every alternate data stream.
fn entries_of(record: &Record, source: &str, drive: &str, folders: &Folders) -> Vec<Value> {
    let mut names: Vec<Name> = record.names().collect();
    names.sort_by_key(|name| name.namespace);
    if names.is_empty() {
        return Vec::new();
    }
    let in_use = record.flags & IN_USE != 0;
    let is_directory = record.flags & DIRECTORY != 0;
    let data: Vec<&Attribute> = record
        .attributes
        .iter()
        .filter(|attribute| attribute.kind == DATA)
        .collect();
    // A stream too long for one record carries on in others; its first
    // part is the one that counts.
    let streams: Vec<&Attribute> = data
        .iter()
        .copied()
        .filter(|stream| !stream.name.is_empty() && (stream.resident || stream.first_cluster == 0))
        .collect();
    let size = if is_directory {
        0
    } else {
        match data.first() {
            Some(contents) => contents.length(),
            None => record
                .attributes
                .iter()
                .find_map(Attribute::file_name)
                .map_or(0, |name| name.size),
        }
    };
    let standard = record
        .first(STANDARD_INFORMATION)
        .map(|attribute| &attribute.content)
        .filter(|content| content.len() >= 48);
    let time = |at: usize| standard.and_then(|content| u64_at(content, at));
    let (created, modified) = (time(0), time(8));
    let flags = standard.and_then(|content| u32_at(content, 32));
    let mut links: Vec<(&str, (u64, u16))> = names
        .iter()
        .map(|name| (name.name.as_str(), name.parent))
        .collect();
    links.sort_unstable();
    links.dedup();
    let object_id = record
        .first(OBJECT_ID)
        .and_then(|attribute| guid(&attribute.content));
    let reparse_target = record
        .first(REPARSE_POINT)
        .and_then(|attribute| link_target(&attribute.content));
    let logged_stream = record
        .first(LOGGED_UTILITY_STREAM)
        .map(|attribute| attribute.name.clone());
    let error = (!record.errors.is_empty()).then(|| record.errors.join("; "));
    let ms = |ticks: Option<u64>| ticks.and_then(filetime);
    let whole_second = |ticks: Option<u64>| ticks.is_some_and(|t| (t / 10_000) % 1000 == 0);

    let mut entries = Vec::new();
    for name in &names {
        let parent_path = folder_path(name.parent, drive, folders);
        let entry = |stream: Option<&Attribute>| {
            let full = match stream {
                Some(stream) => format!("{}:{}", name.name, stream.name),
                None => name.name.clone(),
            };
            let extension = match stream {
                Some(stream) => extension(&stream.name),
                None if is_directory => None,
                None => extension(&name.name),
            };
            let zone = stream
                .filter(|stream| stream.name == "Zone.Identifier" && stream.resident)
                .map(|stream| {
                    // Some programs write an end mark after the text.
                    let text: String = stream.content.iter().map(|&b| b as char).collect();
                    text.trim_end_matches('\0').to_string()
                });
            json!({
                "source": source,
                "entry": record.entry,
                "sequence": record.sequence,
                "in_use": in_use,
                "is_directory": is_directory,
                "parent_entry": name.parent.0,
                "parent_sequence": name.parent.1,
                "path": format!(r"{parent_path}\{full}"),
                "parent_path": parent_path,
                "name": full,
                "extension": extension,
                "name_type": match name.namespace {
                    0 => "posix",
                    1 => "windows",
                    3 => "dos_windows",
                    _ => "dos",
                },
                "is_ads": stream.is_some(),
                "has_ads": stream.is_none() && !streams.is_empty(),
                "size": stream.map_or(size, Attribute::length),
                "created": ms(created),
                "modified": ms(modified),
                "record_changed": ms(time(16)),
                "accessed": ms(time(24)),
                "fn_created": filetime(name.created),
                "fn_modified": filetime(name.modified),
                "fn_record_changed": filetime(name.record_changed),
                "fn_accessed": filetime(name.accessed),
                "created_before_name": created.is_some_and(|created| created < name.created),
                "usec_zeros": whole_second(created) || whole_second(modified),
                "copied": matches!((created, modified), (Some(c), Some(m)) if m < c),
                "attributes": flags.map(flag_names),
                "si_flags": flags,
                "security_id": standard.and_then(|content| u32_at(content, 52)),
                "usn": standard.and_then(|content| u64_at(content, 64)),
                "lsn": record.lsn,
                "reference_count": links.len(),
                "object_id": object_id,
                "reparse_target": reparse_target,
                "logged_stream": logged_stream,
                "zone_id_contents": zone,
                "fn_attribute_id": name.id,
                "other_attribute_id": match stream {
                    Some(stream) => Some(stream.id),
                    None if is_directory => None,
                    None => data.first().map(|contents| contents.id),
                },
                "error": error,
            })
        };
        entries.push(entry(None));
        for stream in &streams {
            entries.push(entry(Some(stream)));
        }
    }
    entries
}

/// The path of a folder, by following each folder to the one it is in.
fn folder_path(folder: (u64, u16), drive: &str, folders: &Folders) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut at = folder;
    // A damaged table can have folders that are inside one another.
    let mut steps = 0;
    while at != ROOT {
        let Some((name, parent)) = folders.get(&at).filter(|_| steps < 4096) else {
            parts.push(format!(
                r"PathUnknown\Directory with ID 0x{:08X}-{:08X}",
                at.0, at.1
            ));
            break;
        };
        parts.push(name.clone());
        at = *parent;
        steps += 1;
    }
    parts.push(drive.to_string());
    parts.reverse();
    parts.join("\\")
}

/// `.txt` for `notes.txt`; nothing for a name with no dot in it.
pub(crate) fn extension(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    (dot + 1 < name.len()).then(|| name[dot..].to_string())
}

pub(crate) fn flag_names(flags: u32) -> String {
    const NAMES: [(u32, &str); 23] = [
        (0x1, "read_only"),
        (0x2, "hidden"),
        (0x4, "system"),
        (0x10, "directory"),
        (0x20, "archive"),
        (0x40, "device"),
        (0x80, "normal"),
        (0x100, "temporary"),
        (0x200, "sparse"),
        (0x400, "reparse_point"),
        (0x800, "compressed"),
        (0x1000, "offline"),
        (0x2000, "not_content_indexed"),
        (0x4000, "encrypted"),
        (0x8000, "integrity_stream"),
        (0x1_0000, "virtual"),
        (0x2_0000, "no_scrub_data"),
        (0x4_0000, "recall_on_open"),
        (0x40_0000, "recall_on_data_access"),
        (0x8_0000, "pinned"),
        (0x10_0000, "unpinned"),
        (0x1000_0000, "folder"),
        (0x2000_0000, "index_view"),
    ];
    NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Sixteen bytes as Windows writes an identifier.
pub(crate) fn guid(bytes: &[u8]) -> Option<String> {
    let b = bytes.get(..16)?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// Where a symbolic link or a junction points.
fn link_target(content: &[u8]) -> Option<String> {
    // The names start after a header that is four bytes longer for a
    // symbolic link.
    let names = match u32_at(content, 0)? {
        0xa000_000c => 20,
        0xa000_0003 => 16,
        _ => return None,
    };
    let at = names + usize::from(u16_at(content, 8)?);
    let length = usize::from(u16_at(content, 10)?);
    let target = utf16(content.get(at..at + length)?);
    Some(target.replace(r"\??\", ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_not_in_use_that_fails_the_check_is_counted() {
        // A deleted file's record, with the end of its first sector
        // written over.
        let mut deleted = file_record(
            41,
            2,
            0,
            (0, 0),
            &[
                standard(MARCH, MARCH, 0x20),
                named(1, ROOT, "gone.txt", 1, MARCH),
            ],
        );
        deleted[510..512].copy_from_slice(&[0xEE, 0xEE]);
        let mut entries = Vec::new();
        let summary = Mft("mft_system")
            .parse_each(&[table(&[(41, deleted)])], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        assert_eq!(summary["unused_records_failing_check"], 1);
        let gone = entries.iter().find(|e| e["name"] == "gone.txt").unwrap();
        assert_eq!(gone["in_use"], false);
        assert_eq!(gone["error"], Value::Null);
    }

    #[test]
    fn a_time_of_zero_is_no_time() {
        let record = file_record(
            41,
            1,
            IN_USE,
            (0, 0),
            &[standard(0, 0, 0x20), named(1, ROOT, "blank.txt", 1, 0)],
        );
        let mut entries = Vec::new();
        Mft("mft_system")
            .parse_each(&[table(&[(41, record)])], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        let blank = entries
            .iter()
            .find(|e| e["name"] == "blank.txt")
            .expect("the record is read");
        for field in [
            "created",
            "modified",
            "record_changed",
            "accessed",
            "fn_created",
            "fn_modified",
            "fn_record_changed",
            "fn_accessed",
        ] {
            assert_eq!(blank[field], Value::Null, "{field}");
        }
    }

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const DAY: u64 = 864_000_000_000;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// An attribute kept in the record.
    fn resident(kind: u32, id: u16, name: &str, content: &[u8]) -> Vec<u8> {
        let name = wide(name);
        let content_at = 0x18 + name.len().div_ceil(8) * 8;
        let size = (content_at + content.len()).div_ceil(8) * 8;
        let mut raw = vec![0u8; size.max(0x18)];
        raw[0..4].copy_from_slice(&kind.to_le_bytes());
        let whole = raw.len() as u32;
        raw[4..8].copy_from_slice(&whole.to_le_bytes());
        raw[9] = (name.len() / 2) as u8;
        raw[10..12].copy_from_slice(&0x18u16.to_le_bytes());
        raw[14..16].copy_from_slice(&id.to_le_bytes());
        raw[16..20].copy_from_slice(&(content.len() as u32).to_le_bytes());
        raw[20..22].copy_from_slice(&(content_at as u16).to_le_bytes());
        raw[0x18..0x18 + name.len()].copy_from_slice(&name);
        raw[content_at..content_at + content.len()].copy_from_slice(content);
        raw
    }

    /// Contents kept elsewhere on the volume: only their size is here.
    fn elsewhere(id: u16, name: &str, size: u64) -> Vec<u8> {
        let name = wide(name);
        let mut raw = vec![0u8; 0x48 + name.len().div_ceil(8) * 8];
        raw[0..4].copy_from_slice(&DATA.to_le_bytes());
        let length = raw.len() as u32;
        raw[4..8].copy_from_slice(&length.to_le_bytes());
        raw[8] = 1;
        raw[9] = (name.len() / 2) as u8;
        raw[10..12].copy_from_slice(&0x48u16.to_le_bytes());
        raw[14..16].copy_from_slice(&id.to_le_bytes());
        raw[48..56].copy_from_slice(&size.to_le_bytes());
        raw[0x48..0x48 + name.len()].copy_from_slice(&name);
        raw
    }

    fn standard(created: u64, modified: u64, flags: u32) -> Vec<u8> {
        let mut content = vec![0u8; 72];
        for (index, time) in [created, modified, modified, modified].iter().enumerate() {
            content[index * 8..index * 8 + 8].copy_from_slice(&time.to_le_bytes());
        }
        content[32..36].copy_from_slice(&flags.to_le_bytes());
        content[52..56].copy_from_slice(&264u32.to_le_bytes());
        content[64..72].copy_from_slice(&4096u64.to_le_bytes());
        resident(STANDARD_INFORMATION, 0, "", &content)
    }

    fn named(id: u16, parent: (u64, u16), name: &str, namespace: u8, created: u64) -> Vec<u8> {
        let mut content = vec![0u8; 66];
        let parent = parent.0 | u64::from(parent.1) << 48;
        content[0..8].copy_from_slice(&parent.to_le_bytes());
        for index in 1..5 {
            content[index * 8..index * 8 + 8].copy_from_slice(&created.to_le_bytes());
        }
        content[48..56].copy_from_slice(&777u64.to_le_bytes());
        content[64] = name.encode_utf16().count() as u8;
        content[65] = namespace;
        content.extend(wide(name));
        resident(FILE_NAME, id, "", &content)
    }

    fn file_record(
        entry: u32,
        sequence: u16,
        flags: u16,
        base: (u64, u16),
        attributes: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 1024];
        raw[0..4].copy_from_slice(b"FILE");
        raw[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        raw[6..8].copy_from_slice(&3u16.to_le_bytes());
        raw[8..16].copy_from_slice(&(1000 + u64::from(entry)).to_le_bytes());
        raw[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        raw[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        raw[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        raw[0x1c..0x20].copy_from_slice(&1024u32.to_le_bytes());
        let base = base.0 | u64::from(base.1) << 48;
        raw[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        raw[0x2c..0x30].copy_from_slice(&entry.to_le_bytes());
        let mut at = 0x38;
        for attribute in attributes {
            raw[at..at + attribute.len()].copy_from_slice(attribute);
            at += attribute.len();
        }
        raw[at..at + 4].copy_from_slice(&END.to_le_bytes());
        raw[0x18..0x1c].copy_from_slice(&(at as u32 + 8).to_le_bytes());
        // The ends of the two sectors go in the list, the check in their
        // place.
        raw[0x30..0x32].copy_from_slice(&[0x07, 0x00]);
        for sector in 1..3 {
            let end = sector * 512 - 2;
            let saved = [raw[end], raw[end + 1]];
            raw[0x30 + sector * 2..0x32 + sector * 2].copy_from_slice(&saved);
            raw[end..end + 2].copy_from_slice(&[0x07, 0x00]);
        }
        raw
    }

    fn table(records: &[(u32, Vec<u8>)]) -> SourceFile {
        let last = records.iter().map(|(entry, _)| *entry).max().unwrap();
        let mut bytes = vec![0u8; (last as usize + 1) * 1024];
        // The table's own record comes first.
        bytes[..1024].copy_from_slice(&file_record(
            0,
            1,
            IN_USE,
            (0, 0),
            &[named(0, ROOT, "$MFT", 3, MARCH)],
        ));
        for (entry, record) in records {
            let at = *entry as usize * 1024;
            bytes[at..at + 1024].copy_from_slice(record);
        }
        SourceFile::from_bytes(r"C:\$MFT", bytes)
    }

    fn sample() -> SourceFile {
        let folder = (40, 2);
        let zone = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.test/tool.exe\r\n";
        let mut link = vec![0u8; 20];
        link[0..4].copy_from_slice(&0xa000_000cu32.to_le_bytes());
        let target = wide(r"\??\D:\Elsewhere");
        link[10..12].copy_from_slice(&(target.len() as u16).to_le_bytes());
        link.extend(&target);
        table(&[
            (
                5,
                file_record(
                    5,
                    5,
                    IN_USE | DIRECTORY,
                    (0, 0),
                    &[standard(MARCH, MARCH, 6), named(1, ROOT, ".", 3, MARCH)],
                ),
            ),
            (
                40,
                file_record(
                    40,
                    2,
                    IN_USE | DIRECTORY,
                    (0, 0),
                    &[
                        standard(MARCH, MARCH, 0x10),
                        named(1, ROOT, "Tools", 3, MARCH),
                    ],
                ),
            ),
            // A download: a long and a short name, a second name in another
            // folder, and the mark of where it came from. Its creation time
            // was set a day back.
            (
                41,
                file_record(
                    41,
                    3,
                    IN_USE,
                    (0, 0),
                    &[
                        standard(MARCH - DAY, MARCH + DAY, 0x20),
                        named(2, folder, "tool program.exe", 1, MARCH),
                        named(3, folder, "TOOLPR~1.EXE", DOS, MARCH),
                        named(4, ROOT, "link.exe", 0, MARCH),
                        resident(OBJECT_ID, 5, "", &[0x11; 16]),
                        elsewhere(6, "", 123_456),
                        resident(DATA, 7, "Zone.Identifier", zone),
                    ],
                ),
            ),
            // Deleted, from a folder that is gone from the table too.
            (
                42,
                file_record(
                    42,
                    9,
                    0,
                    (0, 0),
                    &[
                        standard(MARCH + DAY, MARCH, 0x22),
                        named(1, (77, 4), "notes", 3, MARCH + DAY),
                        resident(DATA, 2, "", b"gone"),
                    ],
                ),
            ),
            // A deleted folder is still known, by the sequence it had.
            (
                43,
                file_record(
                    43,
                    8,
                    DIRECTORY,
                    (0, 0),
                    &[standard(MARCH, MARCH, 0), named(1, folder, "Old", 3, MARCH)],
                ),
            ),
            (
                44,
                file_record(
                    44,
                    1,
                    0,
                    (0, 0),
                    &[
                        standard(MARCH, MARCH, 0),
                        named(1, (43, 7), "kept.txt", 3, MARCH),
                    ],
                ),
            ),
            (
                45,
                file_record(
                    45,
                    1,
                    IN_USE | DIRECTORY,
                    (0, 0),
                    &[
                        standard(MARCH, MARCH, 0x400),
                        named(1, ROOT, "Shortcut", 3, MARCH),
                        resident(REPARSE_POINT, 2, "", &link),
                    ],
                ),
            ),
            // A file with so many attributes that some are in another
            // record: here, its contents.
            (
                46,
                file_record(
                    46,
                    1,
                    IN_USE,
                    (0, 0),
                    &[
                        standard(MARCH, MARCH, 0),
                        named(1, folder, "big.bin", 3, MARCH),
                    ],
                ),
            ),
            (
                47,
                file_record(47, 1, IN_USE, (46, 1), &[elsewhere(0, "", 9_000_000_000)]),
            ),
        ])
    }

    #[test]
    fn every_name_and_stream_of_every_record_is_an_entry() {
        let parser = Mft("mft_system");
        let mut entries = Vec::new();
        let summary = parser
            .parse_each(&[sample()], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("mft_system", parser.fields(), &entries);
        let find = |path: &str| {
            entries
                .iter()
                .find(|e| e["path"] == path)
                .unwrap_or_else(|| panic!("{path} is not among the entries"))
        };

        let tool = find(r"C:\Tools\tool program.exe");
        assert_eq!(tool["source"], r"C:\$MFT");
        assert_eq!((&tool["entry"], &tool["sequence"]), (&json!(41), &json!(3)));
        assert_eq!(tool["in_use"], true);
        assert_eq!(tool["is_directory"], false);
        assert_eq!(tool["parent_entry"], 40);
        assert_eq!(tool["parent_path"], r"C:\Tools");
        assert_eq!(tool["name_type"], "windows");
        assert_eq!(tool["extension"], ".exe");
        assert_eq!(tool["size"], 123_456);
        assert_eq!(tool["created"], MARCH_MS - 86_400_000);
        assert_eq!(tool["modified"], MARCH_MS + 86_400_000);
        assert_eq!(tool["fn_created"], MARCH_MS);
        assert_eq!(tool["created_before_name"], true);
        assert_eq!(tool["copied"], false);
        assert_eq!(tool["usec_zeros"], true);
        assert_eq!(tool["attributes"], "archive");
        assert_eq!(tool["security_id"], 264);
        assert_eq!(tool["usn"], 4096);
        assert_eq!(tool["lsn"], 1041);
        assert_eq!(tool["reference_count"], 2);
        assert_eq!(tool["object_id"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(tool["has_ads"], true);
        assert_eq!(tool["is_ads"], false);
        assert_eq!(tool["fn_attribute_id"], 2);
        assert_eq!(tool["other_attribute_id"], 6);
        // Its other name is an entry too; its short name is not.
        assert_eq!(find(r"C:\link.exe")["entry"], 41);
        assert!(!entries.iter().any(|e| e["name"] == "TOOLPR~1.EXE"));

        let zone = find(r"C:\Tools\tool program.exe:Zone.Identifier");
        assert_eq!(zone["is_ads"], true);
        assert_eq!(zone["has_ads"], false);
        assert_eq!(zone["size"], 65);
        assert_eq!(zone["extension"], ".Identifier");
        assert!(zone["zone_id_contents"]
            .as_str()
            .unwrap()
            .contains("HostUrl=https://example.test/tool.exe"));
        assert_eq!(tool["zone_id_contents"], Value::Null);

        let notes = find(r"C:\PathUnknown\Directory with ID 0x0000004D-00000004\notes");
        assert_eq!(notes["in_use"], false);
        assert_eq!(notes["size"], 4);
        assert_eq!(notes["extension"], Value::Null);
        assert_eq!(notes["copied"], true);
        assert_eq!(notes["created_before_name"], false);
        assert_eq!(notes["attributes"], "hidden, archive");

        let folder = find(r"C:\Tools\Old");
        assert_eq!(folder["in_use"], false);
        assert_eq!(folder["is_directory"], true);
        assert_eq!(folder["size"], 0);
        // What was in the deleted folder still has its path.
        assert_eq!(find(r"C:\Tools\Old\kept.txt")["in_use"], false);
        // No contents of its own: the size kept with the name.
        assert_eq!(find(r"C:\Tools\Old\kept.txt")["size"], 777);

        let shortcut = find(r"C:\Shortcut");
        assert_eq!(shortcut["reparse_target"], r"D:\Elsewhere");
        assert_eq!(shortcut["attributes"], "reparse_point");

        // The record that carries on from another is part of that one.
        assert_eq!(find(r"C:\Tools\big.bin")["size"], 9_000_000_000u64);
        assert!(!entries.iter().any(|e| e["entry"] == 47));

        assert_eq!(find(r"C:\.")["entry"], 5);
        // Twelve: the stream is listed after each of its file's two names.
        assert_eq!(entries.len(), 12);
        assert_eq!(summary["records"], 10);
        assert_eq!(summary["entries"], 12);
        assert_eq!(summary["deleted"], 3);
        assert_eq!(summary["in_use"], 7);
        assert_eq!(summary["alternate_data_streams"], 2);
        assert_eq!(summary["extension_records"], 1);
        assert_eq!(summary["unused_records"], 38);
        assert_eq!(summary["created_before_name"], 2);
        // Collected whole, it is the same.
        assert_eq!(parser.parse(&[sample()]).unwrap(), entries);
    }

    #[test]
    fn a_record_not_written_whole_says_so_and_damage_never_panics() {
        let parser = Mft("mft_data");
        let SourceFile { content, .. } = sample();
        let crate::Content::Bytes(good) = content else {
            unreachable!()
        };
        let parse = |bytes: Vec<u8>| parser.parse(&[SourceFile::from_bytes(r"D:\$MFT", bytes)]);

        // The end of a sector without its check value.
        let mut torn = good.to_vec();
        torn[41 * 1024 + 510] ^= 0xff;
        let entries = parse(torn).unwrap();
        let tool = entries.iter().find(|e| e["name"] == "link.exe").unwrap();
        assert_eq!(
            tool["error"],
            "sector 1 of the record was not written whole"
        );
        assert_eq!(tool["path"], r"D:\link.exe");

        assert!(parse(b"not a table at all, whatever its name".to_vec()).is_err());
        assert!(parse(Vec::new()).is_err());
        let mut odd = good.to_vec();
        odd[0x1c..0x20].copy_from_slice(&1000u32.to_le_bytes());
        assert!(parse(odd).is_err());
        // A table cut short is read as far as it goes.
        assert!(!parse(good[..42 * 1024 + 300].to_vec()).unwrap().is_empty());
        // Whatever a record holds, it is read or passed over.
        for at in (1024..good.len()).step_by(13) {
            let mut changed = good.to_vec();
            changed[at] ^= 0xff;
            changed[at + 1] = 0xff;
            let _ = parse(changed);
        }
    }

    #[test]
    fn extensions_and_identifiers_are_written_the_usual_way() {
        assert_eq!(extension("a.tar.gz").as_deref(), Some(".gz"));
        assert_eq!(extension("README"), None);
        assert_eq!(extension("trailing."), None);
        assert_eq!(
            guid(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]).as_deref(),
            Some("04030201-0605-0807-090a-0b0c0d0e0f10")
        );
        assert_eq!(drive_of(r"D:\$MFT"), "D:");
        assert_eq!(drive_of("/evidence/mft"), "");
    }
}
