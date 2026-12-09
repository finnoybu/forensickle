//! The NTFS transaction log (`$LogFile`), one entry for each record in it.
//!
//! Before NTFS changes its own structures (a file's record in the file
//! table, a folder's index, the bitmap of clusters in use) it writes what
//! it is about to do to its log, with what to redo and what to undo, so
//! that a volume can be put right after a crash. The log is a ring of a
//! few tens of megabytes, written over from its start when it is full: on
//! a busy volume it covers minutes to hours. In that time it holds files'
//! records as they were written, index entries added and removed (names
//! of files created, renamed and deleted), changes to files' times
//! (including times set back by a program), and attributes created and
//! deleted.
//!
//! The log starts with two restart pages, then (since Windows 8) 32 pages
//! holding the newest copies of pages being written, then the pages of
//! records. A record's number, its LSN, is its place in the ring with the
//! number of times round in its top bits. Records run from page to page;
//! some are left from earlier times round where newer ones did not reach.
//! Every record that can be found is reported, in LSN order.
//!
//! An operation on a file's record names the record by where it is in the
//! file table. Any other operation names an attribute that was open at the
//! time, by its place in a table NTFS writes to the log at each
//! checkpoint; the file and attribute are taken from that table.
//!
//! Field notes:
//!
//!   source, offset    the log read, and where the record is in it
//!   lsn               the record's number
//!   previous_lsn      the transaction's record before this one
//!   undo_next_lsn     the next record to undo for the transaction
//!   transaction_id    the transaction's slot, which is used again
//!   transaction_first_lsn
//!                     the transaction's first record: what tells one
//!                     transaction from another in the same slot
//!   record_type       ClientRecord, or ClientRestart (a checkpoint)
//!   redo_operation, undo_operation
//!                     what the record does and what undoes it, as NTFS
//!                     names its operations
//!   target_entry, target_sequence
//!                     the file the operation changes
//!   target_attribute_type, target_attribute_name
//!                     for an operation on an open attribute, which one
//!   target_inferred   true where the table the attribute was found in is
//!                     from across records that are missing, so it may be
//!                     wrong
//!   target_attribute, target_vcn, lcns, record_offset, attribute_offset,
//!   cluster_block_offset, redo_length, undo_length
//!                     as the record gives them
//!   truncated         the record runs on into a page that is missing or
//!                     damaged, so what it holds is cut short
//!   entry, sequence   the file the record's data is about: the record
//!                     written, or the file an index entry names
//!   name, parent_entry, parent_sequence
//!                     its name and folder, where the data has them
//!   created, modified, record_changed, accessed
//!                     the times in the data
//!   size              the size in the data
//!   attributes, attribute_flags
//!                     the file's attributes, in words and as stored
//!   attribute_type    the attribute the data is
//!   details           what the record does, in words, and what was there
//!                     before where the undo data says

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::mft::flag_names;
use crate::{ParseError, Parser, SourceFile};

pub struct NtfsLogFile;

const FIELDS: [&str; 38] = [
    "source",
    "offset",
    "lsn",
    "previous_lsn",
    "undo_next_lsn",
    "transaction_id",
    "transaction_first_lsn",
    "record_type",
    "redo_operation",
    "undo_operation",
    "target_entry",
    "target_sequence",
    "target_attribute_type",
    "target_attribute_name",
    "target_inferred",
    "target_attribute",
    "target_vcn",
    "lcns",
    "record_offset",
    "attribute_offset",
    "cluster_block_offset",
    "redo_length",
    "undo_length",
    "truncated",
    "entry",
    "sequence",
    "name",
    "parent_entry",
    "parent_sequence",
    "created",
    "modified",
    "record_changed",
    "accessed",
    "size",
    "attributes",
    "attribute_flags",
    "attribute_type",
    "details",
];

const HEADER: usize = 0x30;
const NTFS_HEADER: usize = 0x20;
const FILE_RECORD: usize = 1024;

const OPERATIONS: [&str; 38] = [
    "Noop",
    "CompensationLogRecord",
    "InitializeFileRecordSegment",
    "DeallocateFileRecordSegment",
    "WriteEndOfFileRecordSegment",
    "CreateAttribute",
    "DeleteAttribute",
    "UpdateResidentValue",
    "UpdateNonresidentValue",
    "UpdateMappingPairs",
    "DeleteDirtyClusters",
    "SetNewAttributeSizes",
    "AddIndexEntryRoot",
    "DeleteIndexEntryRoot",
    "AddIndexEntryAllocation",
    "DeleteIndexEntryAllocation",
    "WriteEndOfIndexBuffer",
    "SetIndexEntryVcnRoot",
    "SetIndexEntryVcnAllocation",
    "UpdateFileNameRoot",
    "UpdateFileNameAllocation",
    "SetBitsInNonresidentBitMap",
    "ClearBitsInNonresidentBitMap",
    "HotFix",
    "EndTopLevelAction",
    "PrepareTransaction",
    "CommitTransaction",
    "ForgetTransaction",
    "OpenNonresidentAttribute",
    "OpenAttributeTableDump",
    "AttributeNamesDump",
    "DirtyPageTableDump",
    "TransactionTableDump",
    "UpdateRecordDataRoot",
    "UpdateRecordDataAllocation",
    "UpdateRelativeDataInIndex",
    "UpdateRelativeDataInIndex2",
    "ZeroEndOfFileRecord",
];

const INITIALIZE_FILE_RECORD: u16 = 0x02;
const DEALLOCATE_FILE_RECORD: u16 = 0x03;
const CREATE_ATTRIBUTE: u16 = 0x05;
const DELETE_ATTRIBUTE: u16 = 0x06;
const UPDATE_RESIDENT_VALUE: u16 = 0x07;
const ADD_INDEX_ROOT: u16 = 0x0C;
const DELETE_INDEX_ROOT: u16 = 0x0D;
const ADD_INDEX_ALLOCATION: u16 = 0x0E;
const DELETE_INDEX_ALLOCATION: u16 = 0x0F;
const UPDATE_NAME_ROOT: u16 = 0x13;
const UPDATE_NAME_ALLOCATION: u16 = 0x14;
const OPEN_ATTRIBUTE: u16 = 0x1C;
const OPEN_TABLE_DUMP: u16 = 0x1D;
const NAMES_DUMP: u16 = 0x1E;

/// Operations on a file's record, which name it by where it is.
const ON_FILE_RECORDS: [u16; 14] = [
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0B, 0x0C, 0x0D, 0x11, 0x13, 0x21, 0x25,
];
/// Operations that change no attribute.
const NO_TARGET: [u16; 10] = [0x00, 0x01, 0x18, 0x19, 0x1A, 0x1B, 0x1D, 0x1E, 0x1F, 0x20];

fn operation(code: u16) -> String {
    OPERATIONS
        .get(code as usize)
        .map_or_else(|| format!("0x{code:02X}"), |name| name.to_string())
}

fn attribute_type(code: u32) -> String {
    match code {
        0x10 => "$STANDARD_INFORMATION",
        0x20 => "$ATTRIBUTE_LIST",
        0x30 => "$FILE_NAME",
        0x40 => "$OBJECT_ID",
        0x50 => "$SECURITY_DESCRIPTOR",
        0x60 => "$VOLUME_NAME",
        0x70 => "$VOLUME_INFORMATION",
        0x80 => "$DATA",
        0x90 => "$INDEX_ROOT",
        0xA0 => "$INDEX_ALLOCATION",
        0xB0 => "$BITMAP",
        0xC0 => "$REPARSE_POINT",
        0xD0 => "$EA_INFORMATION",
        0xE0 => "$EA",
        0xF0 => "$PROPERTY_SET",
        0x100 => "$LOGGED_UTILITY_STREAM",
        _ => return format!("0x{code:X}"),
    }
    .to_string()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes(s.try_into().expect("4 bytes")))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .map_or(0, |s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// A time as stored, or `None` where it is not one.
fn time(raw: u64) -> Option<i64> {
    let signed = raw as i64;
    (signed > 0 && raw <= 2_650_467_743_999_999_999).then(|| filetime_ms(raw))
}

/// Puts back the two bytes at the end of each sector of a page. False
/// where a sector end does not hold the check value (a torn write).
fn fix_up(page: &mut [u8]) -> bool {
    let usa = u16_at(page, 4) as usize;
    let count = u16_at(page, 6) as usize;
    if count < 2 || usa < 8 || usa + count * 2 > page.len() {
        return false;
    }
    let check = u16_at(page, usa);
    let mut sound = true;
    for i in 1..count {
        if i * 512 > page.len() {
            break;
        }
        let end = i * 512 - 2;
        if u16_at(page, end) != check {
            sound = false;
        }
        page[end] = page[usa + i * 2];
        page[end + 1] = page[usa + i * 2 + 1];
    }
    sound
}

struct RestartArea {
    current_lsn: u64,
    flags: u16,
    sequence_bits: u32,
    file_size: u64,
    data_offset: usize,
}

struct RestartPage {
    offset: usize,
    signature: [u8; 4],
    sound: bool,
    page_size: usize,
    major: i16,
    minor: i16,
    area: Option<RestartArea>,
}

fn page_size_at(bytes: &[u8], at: usize) -> usize {
    let size = u32_at(bytes, at + 20) as usize;
    if (0x200..=0x10000).contains(&size) && size.is_power_of_two() {
        size
    } else {
        0x1000
    }
}

fn restart_page(bytes: &[u8], offset: usize) -> RestartPage {
    let mut page = bytes.to_vec();
    let sound = fix_up(&mut page);
    let restart = u16_at(&page, 24) as usize;
    let area = (restart >= 0x1E && restart + 0x30 <= page.len()).then(|| RestartArea {
        current_lsn: u64_at(&page, restart),
        flags: u16_at(&page, restart + 14),
        sequence_bits: u32_at(&page, restart + 16),
        file_size: u64_at(&page, restart + 24),
        data_offset: u16_at(&page, restart + 38) as usize,
    });
    RestartPage {
        offset,
        signature: page[..4].try_into().expect("4 bytes"),
        sound,
        page_size: u32_at(&page, 20) as usize,
        major: u16_at(&page, 28) as i16,
        minor: u16_at(&page, 26) as i16,
        area,
    }
}

/// One record of the log.
struct Record {
    offset: usize,
    lsn: u64,
    previous: u64,
    undo_next: u64,
    kind: u32,
    transaction: u32,
    data: Vec<u8>,
    truncated: bool,
    first_lsn: u64,
}

/// An attribute open at the time: its place in the checkpoint's table, and
/// which file and attribute it is.
#[derive(Clone)]
struct OpenAttribute {
    index: u16,
    reference: u64,
    kind: u32,
    name: Option<String>,
    defined_at: u64,
    from_checkpoint: bool,
}

const ENTRY_V1: usize = 0x28;
const ENTRY_V0: usize = 0x2C;

fn open_attribute(
    index: u16,
    data: &[u8],
    at: usize,
    size: usize,
    lsn: u64,
    checkpoint: bool,
) -> OpenAttribute {
    let (reference, kind) = if size >= ENTRY_V0 {
        (u64_at(data, at + 0x08), u32_at(data, at + 0x1C))
    } else {
        (u64_at(data, at + 0x10), u32_at(data, at + 0x08))
    };
    OpenAttribute {
        index,
        reference,
        kind,
        name: None,
        defined_at: lsn,
        from_checkpoint: checkpoint,
    }
}

fn open_table(data: &[u8], lsn: u64, problems: &mut Vec<String>) -> Vec<OpenAttribute> {
    let mut out = Vec::new();
    if data.len() < 0x18 {
        return out;
    }
    let size = u16_at(data, 0) as usize;
    let count = u16_at(data, 2) as usize;
    if size != ENTRY_V1 && size != ENTRY_V0 {
        problems.push(format!(
            "LSN {lsn}: open attribute table entries of 0x{size:X} bytes are not known"
        ));
        return out;
    }
    for i in 0..count {
        let at = 0x18 + i * size;
        if at + size > data.len() || at > u16::MAX as usize {
            problems.push(format!(
                "LSN {lsn}: the open attribute table says it has {count} entries, and only {i} fit"
            ));
            break;
        }
        if u32_at(data, at) == 0xFFFF_FFFF {
            out.push(open_attribute(at as u16, data, at, size, lsn, true));
        }
    }
    out
}

fn attribute_names(data: &[u8]) -> HashMap<u16, String> {
    let mut names = HashMap::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let index = u16_at(data, at);
        let length = u16_at(data, at + 2) as usize;
        if index == 0 && length == 0 {
            break;
        }
        if at + 4 + length > data.len() {
            break;
        }
        names.insert(index, utf16(&data[at + 4..at + 4 + (length & !1)]));
        at += 4 + length + 2;
    }
    names
}

/// The NTFS part of a client record. What it writes and what it undoes
/// are read where they are in the record and not copied out of it: a log
/// has a million records and more.
struct Ntfs<'a> {
    redo: u16,
    undo: u16,
    redo_length: u16,
    undo_length: u16,
    target_attribute: u16,
    record_offset: u16,
    attribute_offset: u16,
    cluster_block_offset: u16,
    target_block_size: u16,
    target_vcn: i64,
    lcns: Vec<i64>,
    redo_data: &'a [u8],
    undo_data: &'a [u8],
}

fn slice<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    what: &str,
    lsn: u64,
    problems: &mut Vec<String>,
) -> &'a [u8] {
    if length == 0 || offset >= data.len() {
        return &[];
    }
    let end = if offset + length > data.len() {
        problems.push(format!(
            "LSN {lsn}: the {what} data at 0x{offset:X} (0x{length:X} bytes) is cut off at 0x{:X}",
            data.len()
        ));
        data.len()
    } else {
        offset + length
    };
    &data[offset..end]
}

fn ntfs<'a>(data: &'a [u8], lsn: u64, problems: &mut Vec<String>) -> Ntfs<'a> {
    let count = u16_at(data, 14) as usize;
    let mut lcns = Vec::new();
    for i in 0..count {
        let at = NTFS_HEADER + i * 8;
        if at + 8 > data.len() {
            problems.push(format!(
                "LSN {lsn}: {count} cluster numbers do not fit in 0x{:X} bytes",
                data.len()
            ));
            break;
        }
        lcns.push(u64_at(data, at) as i64);
    }
    let (redo_offset, redo_length) = (u16_at(data, 4), u16_at(data, 6));
    let (undo_offset, undo_length) = (u16_at(data, 8), u16_at(data, 10));
    Ntfs {
        redo: u16_at(data, 0),
        undo: u16_at(data, 2),
        redo_length,
        undo_length,
        target_attribute: u16_at(data, 12),
        record_offset: u16_at(data, 16),
        attribute_offset: u16_at(data, 18),
        cluster_block_offset: u16_at(data, 20),
        target_block_size: u16_at(data, 22),
        target_vcn: u64_at(data, 24) as i64,
        lcns,
        redo_data: slice(
            data,
            redo_offset as usize,
            redo_length as usize,
            "redo",
            lsn,
            problems,
        ),
        undo_data: slice(
            data,
            undo_offset as usize,
            undo_length as usize,
            "undo",
            lsn,
            problems,
        ),
    }
}

impl Ntfs<'_> {
    fn on_file_record(&self) -> bool {
        ON_FILE_RECORDS.contains(&self.redo) || ON_FILE_RECORDS.contains(&self.undo)
    }

    fn target_entry(&self, cluster_size: u64) -> Option<u64> {
        self.on_file_record().then(|| {
            let size = if self.target_block_size > 0 {
                u64::from(self.target_block_size) * 512
            } else {
                FILE_RECORD as u64
            };
            ((self.target_vcn as u64).wrapping_mul(cluster_size)
                + u64::from(self.cluster_block_offset) * 512)
                / size
        })
    }

    /// A whole file record written to the log, and the number its header
    /// gives it.
    fn file_record(&self) -> Option<(&[u8], Option<u64>)> {
        (self.redo == INITIALIZE_FILE_RECORD
            && self.redo_data.len() >= 0x30
            && &self.redo_data[..4] == b"FILE")
            .then(|| {
                let first = u16_at(&self.redo_data, 0x14);
                let number = (first >= 0x38).then(|| u64::from(u32_at(&self.redo_data, 0x2C)));
                (self.redo_data, number)
            })
    }
}

/// What a $FILE_NAME value says.
struct FileName {
    parent: u64,
    times: [u64; 4],
    size: u64,
    flags: u32,
    namespace: u8,
    name: String,
}

fn file_name(value: &[u8]) -> Option<FileName> {
    let length = *value.get(0x40)? as usize;
    let raw = value.get(0x42..0x42 + 2 * length)?;
    Some(FileName {
        parent: u64_at(value, 0),
        times: [
            u64_at(value, 8),
            u64_at(value, 16),
            u64_at(value, 24),
            u64_at(value, 32),
        ],
        size: u64_at(value, 0x30),
        flags: u32_at(value, 0x38),
        namespace: value[0x41],
        name: utf16(raw),
    })
}

/// What a record's data says, set on its entry.
#[derive(Default)]
struct Decoded {
    entry: Option<u64>,
    sequence: Option<u64>,
    name: Option<String>,
    parent: Option<u64>,
    times: Option<[Option<i64>; 4]>,
    size: Option<u64>,
    flags: Option<u32>,
    attribute_type: Option<String>,
    details: Option<String>,
}

impl Decoded {
    fn file_name(&mut self, f: &FileName) {
        self.name = Some(f.name.clone());
        self.parent = Some(f.parent);
        self.times = Some(f.times.map(time));
        self.size = Some(f.size);
        self.flags = Some(f.flags);
    }
}

/// A resident attribute's value, or a non-resident one's length.
fn attribute_value(attribute: &[u8]) -> (Option<&[u8]>, Option<u64>) {
    if attribute.get(8) == Some(&1) {
        return (None, Some(u64_at(attribute, 0x30)));
    }
    let length = u32_at(attribute, 0x10) as usize;
    let offset = u16_at(attribute, 0x14) as usize;
    (attribute.get(offset..offset + length), None)
}

fn attribute_name(attribute: &[u8]) -> String {
    let length = attribute.get(9).copied().unwrap_or(0) as usize;
    let offset = u16_at(attribute, 10) as usize;
    attribute
        .get(offset..offset + 2 * length)
        .map(utf16)
        .unwrap_or_default()
}

/// A file record written to the log: its sequence, whether it is a folder,
/// its name, its times and attributes, and its size.
fn decode_file_record(record: &[u8], decoded: &mut Decoded) {
    let mut padded = record.to_vec();
    if padded.len() < FILE_RECORD {
        padded.resize(FILE_RECORD, 0);
    }
    let flags = u16_at(&padded, 0x16);
    decoded.sequence = Some(u64::from(u16_at(&padded, 0x10)));
    let mut said = Vec::new();
    if flags & 1 != 0 {
        said.push("in use");
    }
    if flags & 2 != 0 {
        said.push("folder");
    }
    decoded.details = Some(if said.is_empty() {
        "file record written".to_string()
    } else {
        format!("file record written ({})", said.join(", "))
    });
    let mut names = Vec::new();
    let mut standard = None;
    let mut data_size = None;
    let mut at = u16_at(&padded, 0x14) as usize;
    while at + 16 <= padded.len() {
        let kind = u32_at(&padded, at);
        let length = u32_at(&padded, at + 4) as usize;
        if kind == 0xFFFF_FFFF || length < 16 || at + length > padded.len() {
            break;
        }
        let attribute = &padded[at..at + length];
        let (value, outside) = attribute_value(attribute);
        match kind {
            0x10 => standard = value.map(<[u8]>::to_vec),
            0x30 => names.extend(value.and_then(file_name)),
            0x80 if attribute_name(attribute).is_empty() => {
                data_size = outside.or(value.map(|v| v.len() as u64));
            }
            _ => {}
        }
        at += length;
    }
    let name = names
        .iter()
        .find(|n| n.namespace != 2)
        .or_else(|| names.first());
    if let Some(name) = name {
        decoded.file_name(name);
    }
    // The file's own times and attributes are those of its
    // $STANDARD_INFORMATION, where it has one.
    if let Some(si) = standard.filter(|si| si.len() >= 0x24) {
        decoded.times = Some([0, 8, 16, 24].map(|at| time(u64_at(&si, at))));
        decoded.flags = Some(u32_at(&si, 0x20));
    }
    if flags & 2 == 0 {
        if let Some(size) = data_size {
            decoded.size = Some(size);
        }
    }
}

fn decode_attribute(bytes: &[u8], what: &str, decoded: &mut Decoded) {
    if bytes.len() < 0x18 {
        return;
    }
    let mut size = u32_at(bytes, 4) as usize;
    if size < 0x18 || size > bytes.len() {
        size = bytes.len();
    }
    let attribute = &bytes[..size];
    let kind = u32_at(attribute, 0);
    let name = attribute_name(attribute);
    decoded.attribute_type = Some(attribute_type(kind));
    decoded.details = Some(if name.is_empty() {
        what.to_string()
    } else {
        format!("{what} (named '{name}')")
    });
    let (value, outside) = attribute_value(attribute);
    match kind {
        0x30 => {
            if let Some(f) = value.and_then(file_name) {
                decoded.file_name(&f);
            }
        }
        0x10 => {
            if let Some(si) = value.filter(|v| v.len() >= 0x24) {
                decoded.times = Some([0, 8, 16, 24].map(|at| time(u64_at(si, at))));
                decoded.flags = Some(u32_at(si, 0x20));
            }
        }
        0x80 => decoded.size = outside.or(value.map(|v| v.len() as u64)),
        _ => {}
    }
}

fn decode_index_entry(data: &[u8], what: &str, decoded: &mut Decoded) {
    let key = u16_at(data, 10) as usize;
    match (key >= 0x42 && 0x10 + key <= data.len())
        .then(|| file_name(&data[0x10..0x10 + key]))
        .flatten()
    {
        Some(f) => {
            let reference = u64_at(data, 0);
            decoded.entry = Some(reference & 0xFFFF_FFFF_FFFF);
            decoded.sequence = Some(reference >> 48);
            decoded.attribute_type = Some("$FILE_NAME".into());
            decoded.details = Some(what.to_string());
            decoded.file_name(&f);
        }
        None => decoded.details = Some(format!("{what} (not of a folder's index of names)")),
    }
}

const TIME_NAMES: [&str; 4] = ["created", "modified", "record changed", "accessed"];

fn when(ms: Option<i64>) -> String {
    match ms {
        Some(ms) => {
            let seconds = ms.div_euclid(1000);
            let days = seconds.div_euclid(86_400);
            let (h, m, s) = (
                seconds.rem_euclid(86_400) / 3600,
                seconds.rem_euclid(3600) / 60,
                seconds.rem_euclid(60),
            );
            // Days to a date (proleptic Gregorian).
            let z = days + 719_468;
            let era = z.div_euclid(146_097);
            let doe = z.rem_euclid(146_097);
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let mo = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = yoe + era * 400 + i64::from(mo <= 2);
            format!(
                "{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}.{:03}",
                ms.rem_euclid(1000)
            )
        }
        None => "(none)".into(),
    }
}

fn decode_name_update(redo: &[u8], undo: &[u8], decoded: &mut Decoded) {
    let read = |d: &[u8]| -> ([Option<i64>; 4], u64, u32) {
        (
            [0, 8, 16, 24].map(|at| time(u64_at(d, at))),
            u64_at(d, 40),
            u32_at(d, 48),
        )
    };
    let (times, size, flags) = read(redo);
    decoded.attribute_type = Some("$FILE_NAME".into());
    decoded.times = Some(times);
    decoded.size = Some(size);
    decoded.flags = Some(flags);
    let mut details = "folder index entry's times and size updated".to_string();
    if undo.len() >= 0x38 {
        let (before, before_size, _) = read(undo);
        let mut previous: Vec<String> = (0..4)
            .filter(|&i| before[i] != times[i])
            .map(|i| format!("{} {}", TIME_NAMES[i], when(before[i])))
            .collect();
        if before_size != size {
            previous.push(format!("size {before_size}"));
        }
        if !previous.is_empty() {
            details.push_str(&format!("; before: {}", previous.join(", ")));
        }
    }
    decoded.details = Some(details);
}

/// A change to the times of a file's $STANDARD_INFORMATION, which is what
/// setting a file's times back looks like.
fn decode_resident_update(
    n: &Ntfs,
    entry: Option<u64>,
    first_attribute: u16,
    decoded: &mut Decoded,
) {
    const RESIDENT_HEADER: u16 = 0x18;
    let Some(entry) = entry else { return };
    if n.record_offset != first_attribute || n.attribute_offset < RESIDENT_HEADER {
        return;
    }
    let value_offset = (n.attribute_offset - RESIDENT_HEADER) as i64;
    let mut values = [None; 4];
    let mut changed = Vec::new();
    let mut previous = Vec::new();
    for (i, slot) in values.iter_mut().enumerate() {
        let at = i as i64 * 8 - value_offset;
        if at < 0 || at as usize + 8 > n.redo_data.len() {
            continue;
        }
        let at = at as usize;
        *slot = time(u64_at(&n.redo_data, at));
        changed.push(TIME_NAMES[i]);
        if at + 8 <= n.undo_data.len() {
            previous.push(format!(
                "{} {}",
                TIME_NAMES[i],
                when(time(u64_at(&n.undo_data, at)))
            ));
        }
    }
    if changed.is_empty() {
        return;
    }
    decoded.attribute_type = Some("$STANDARD_INFORMATION".into());
    decoded.times = Some(values);
    decoded.entry = Some(entry);
    let mut details = format!("file's times changed: {}", changed.join(", "));
    if !previous.is_empty() {
        details.push_str(&format!("; before: {}", previous.join(", ")));
    }
    decoded.details = Some(details);
}

/// Everything read from one log.
struct Log {
    records: Vec<Record>,
    problems: Vec<String>,
    page_size: usize,
    major: i16,
    minor: i16,
    clean: bool,
}

fn read_log(bytes: &[u8]) -> Result<Log, String> {
    if bytes.len() < 0x1000 {
        return Err(format!("the log is only {} bytes", bytes.len()));
    }
    if bytes[..0x1000].iter().all(|&b| b == 0xFF) {
        return Err(
            "the log has not been started (it is all 0xFF, as before a volume is first mounted)"
                .into(),
        );
    }
    let mut problems = Vec::new();
    let mut restarts = Vec::new();
    for offset in [0, page_size_at(bytes, 0)] {
        if offset + 0x200 > bytes.len() {
            continue;
        }
        let size = page_size_at(bytes, offset).min(bytes.len() - offset);
        restarts.push(restart_page(&bytes[offset..offset + size], offset));
    }
    for page in restarts.iter().filter(|p| !p.sound) {
        problems.push(format!(
            "restart page at 0x{:X}: its sector ends do not match (a torn write)",
            page.offset
        ));
    }
    let current = restarts
        .iter()
        .filter(|p| {
            (&p.signature == b"RSTR" || &p.signature == b"CHKD")
                && (0x200..=0x10000).contains(&p.page_size)
                && p.page_size.is_power_of_two()
                && p.area
                    .as_ref()
                    .is_some_and(|a| (4..64).contains(&a.sequence_bits))
        })
        .max_by_key(|p| p.area.as_ref().map_or(0, |a| a.current_lsn))
        .ok_or("no restart page (RSTR or CHKD) that can be used")?;
    let area = current.area.as_ref().expect("filtered");
    let page_size = current.page_size;
    let bits = area.sequence_bits;
    let mut data_offset = area.data_offset;
    if data_offset < 0x28 || data_offset >= page_size - HEADER {
        problems.push(format!(
            "where records start in a page (0x{data_offset:X}) cannot be right; 0x40 is used"
        ));
        data_offset = 0x40;
    }
    let copies = if current.major >= 2 { 32 } else { 2 };
    let log_start = (2 + copies) * page_size;
    let mut log_size = area.file_size as usize;
    if log_size < log_start + page_size || area.file_size > i32::MAX as u64 {
        log_size = bytes.len();
    }
    let log_end = log_size - log_size.saturating_sub(log_start) % page_size;
    if bytes.len() < log_end {
        problems.push(format!(
            "the log should be {log_end} bytes and only {} were read: the pages after are missing",
            bytes.len()
        ));
    }
    let lsn_to_offset = |lsn: u64| -> u64 { (lsn << bits) >> (bits - 3) };

    // The pages of records, and the newest copies of pages being written.
    let mut pages: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut headers: HashMap<usize, (u64, u64)> = HashMap::new();
    let mut page = log_start;
    while page + page_size <= bytes.len().min(log_end) {
        let mut data = bytes[page..page + page_size].to_vec();
        if &data[..4] == b"RCRD" {
            if !fix_up(&mut data) {
                problems.push(format!(
                    "page at 0x{page:X}: its sector ends do not match (a torn write)"
                ));
            }
            headers.insert(page, (u64_at(&data, 8), u64_at(&data, 32)));
            pages.insert(page, data);
        }
        page += page_size;
    }
    for i in 0..copies {
        let offset = (2 + i) * page_size;
        if offset + page_size > bytes.len().min(log_start) {
            break;
        }
        let mut data = bytes[offset..offset + page_size].to_vec();
        if &data[..4] != b"RCRD" {
            continue;
        }
        fix_up(&mut data);
        let (last, last_end) = (u64_at(&data, 8), u64_at(&data, 32));
        if last_end == 0 {
            continue;
        }
        let target = (lsn_to_offset(last_end) as usize) / page_size * page_size;
        if target < log_start || target >= log_end {
            continue;
        }
        if let Some(&(existing_last, existing_end)) = headers.get(&target) {
            let newer = if current.major >= 2 {
                last > existing_last
            } else {
                last_end > existing_end
            };
            if !newer {
                continue;
            }
        }
        headers.insert(target, (last, last_end));
        pages.insert(target, data);
    }

    // The records: from the start of each page's data, following each run
    // of records across pages, then any header whose LSN says it is where
    // it is.
    let mut records: HashMap<u64, Record> = HashMap::new();
    let mut visited: HashSet<usize> = HashSet::new();
    let next_page = |p: usize| {
        if p + page_size >= log_end {
            log_start
        } else {
            p + page_size
        }
    };
    let walk = |mut position: usize,
                records: &mut HashMap<u64, Record>,
                visited: &mut HashSet<usize>,
                problems: &mut Vec<String>| loop {
        let page = position / page_size * page_size;
        let at = position - page;
        let Some(mut data) = pages.get(&page) else {
            return;
        };
        if page_size - at < HEADER || !visited.insert(position) {
            return;
        }
        let lsn = u64_at(data, at);
        if lsn == 0 || lsn_to_offset(lsn) != position as u64 {
            visited.remove(&position);
            return;
        }
        let header = &data[at..at + HEADER];
        let kind = u32_at(header, 32);
        let length = u32_at(header, 24) as usize;
        if !(kind == 1 || kind == 2) || length > log_end - log_start {
            return;
        }
        let mut client = Vec::with_capacity(length);
        let mut data_page = page;
        let mut data_at = at + HEADER;
        let mut truncated = false;
        while client.len() < length {
            let available = (page_size - data_at).min(length - client.len());
            client.extend_from_slice(&data[data_at..data_at + available]);
            data_at += available;
            if client.len() == length {
                break;
            }
            data_page = next_page(data_page);
            match pages.get(&data_page) {
                Some(next) if data_page != page => data = next,
                _ => {
                    truncated = true;
                    break;
                }
            }
            data_at = data_offset;
        }
        if truncated {
            problems.push(format!(
                "LSN {lsn} at 0x{position:X}: {length} bytes of data, of which only {} could be read",
                client.len()
            ));
        }
        records.entry(lsn).or_insert(Record {
            offset: position,
            lsn,
            previous: u64_at(header, 8),
            undo_next: u64_at(header, 16),
            kind,
            transaction: u32_at(header, 36),
            data: client,
            truncated,
            first_lsn: 0,
        });
        if truncated {
            return;
        }
        let next = (data_at + 7) & !7;
        position = if page_size - next.min(page_size) < HEADER {
            next_page(data_page) + data_offset
        } else {
            data_page + next
        };
    };
    let mut starts: Vec<usize> = pages.keys().copied().collect();
    starts.sort_unstable();
    for &page in &starts {
        walk(
            page + data_offset,
            &mut records,
            &mut visited,
            &mut problems,
        );
    }
    for &page in &starts {
        let mut at = data_offset;
        while at + HEADER <= page_size {
            let position = page + at;
            let lsn = u64_at(&pages[&page], at);
            if !visited.contains(&position) && lsn != 0 && lsn_to_offset(lsn) == position as u64 {
                walk(position, &mut records, &mut visited, &mut problems);
            }
            at += 8;
        }
    }
    let mut records: Vec<Record> = records.into_values().collect();
    records.sort_by_key(|r| r.lsn);
    // Each transaction's first record, by following each record back.
    let mut first: HashMap<u64, u64> = HashMap::new();
    for record in &mut records {
        let start = if record.previous == 0 || record.previous >= record.lsn {
            record.lsn
        } else {
            *first.get(&record.previous).unwrap_or(&record.previous)
        };
        first.insert(record.lsn, start);
        record.first_lsn = start;
    }
    Ok(Log {
        records,
        problems,
        page_size,
        major: current.major,
        minor: current.minor,
        clean: area.flags & 2 != 0,
    })
}

impl Parser for NtfsLogFile {
    fn artifact_id(&self) -> &'static str {
        "ntfs_logfile"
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
        let mut summaries = Vec::new();
        for source in sources {
            let io = |e: std::io::Error| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            // Read where it is: the records are taken out of it into the
            // log below, and it is let go of before they are decoded.
            let bytes = source.whole().map_err(io)?;
            let log = match read_log(&bytes) {
                Ok(log) => log,
                Err(why) => {
                    summaries.push(json!({"source": source.original_path, "not_read": why}));
                    continue;
                }
            };
            drop(bytes);
            summaries.push(emit(log, &source.original_path, sink)?);
        }
        Ok(json!({ "logs": summaries }))
    }
}

/// Decodes each record and gives it to `sink`.
fn emit(
    mut log: Log,
    source: &str,
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<Value, ParseError> {
    let mut problems = std::mem::take(&mut log.problems);
    let parsed: Vec<Option<Ntfs>> = log
        .records
        .iter()
        .map(|r| {
            (r.kind == 1 && r.data.len() >= NTFS_HEADER)
                .then(|| ntfs(&r.data, r.lsn, &mut problems))
        })
        .collect();

    // The cluster size: whichever gives the logged file records the
    // numbers they say they have (4096 where none do better).
    let samples: Vec<(&Ntfs, u64)> = parsed
        .iter()
        .flatten()
        .filter_map(|n| {
            n.file_record()
                .and_then(|(_, number)| number.filter(|&x| x > 0))
                .map(|x| (n, x))
        })
        .take(5000)
        .collect();
    let matches = |cluster: u64| {
        samples
            .iter()
            .filter(|(n, x)| n.target_entry(cluster) == Some(*x))
            .count()
    };
    let mut cluster_size = 4096u64;
    let mut best = matches(cluster_size);
    let mut size = 512u64;
    while size <= 2 * 1024 * 1024 {
        let m = matches(size);
        if m > best {
            best = m;
            cluster_size = size;
        }
        size *= 2;
    }
    // Where $STANDARD_INFORMATION starts in a file record: the most common
    // first attribute of the records logged (0x38 where there are none).
    let mut firsts: HashMap<u16, usize> = HashMap::new();
    for n in parsed.iter().flatten() {
        if let Some((record, _)) = n.file_record() {
            let first = u16_at(record, 0x14);
            if first > 0 {
                *firsts.entry(first).or_default() += 1;
            }
        }
    }
    let first_attribute = firsts
        .into_iter()
        .max_by_key(|(first, count)| (*count, std::cmp::Reverse(*first)))
        .map_or(0x38, |(first, _)| first);

    let targets = open_attributes(&log, &parsed, &mut problems);

    let mut counts: HashMap<String, u64> = HashMap::new();
    for (i, record) in log.records.iter().enumerate() {
        let mut out = Map::new();
        for field in FIELDS {
            out.insert(field.to_string(), Value::Null);
        }
        out.insert("source".into(), json!(source));
        out.insert("offset".into(), json!(record.offset));
        out.insert("lsn".into(), json!(record.lsn));
        out.insert("previous_lsn".into(), json!(record.previous));
        out.insert("undo_next_lsn".into(), json!(record.undo_next));
        out.insert("transaction_id".into(), json!(record.transaction));
        out.insert("transaction_first_lsn".into(), json!(record.first_lsn));
        out.insert(
            "record_type".into(),
            json!(if record.kind == 2 {
                "ClientRestart"
            } else {
                "ClientRecord"
            }),
        );
        out.insert("truncated".into(), json!(record.truncated));
        out.insert("target_inferred".into(), json!(false));
        let mut decoded = Decoded::default();
        match &parsed[i] {
            None => {
                if record.kind == 2 {
                    let table = u64_at(&record.data, 0x10);
                    decoded.details = Some(if record.data.len() < 0x40 || table == 0 {
                        "checkpoint, without tables".to_string()
                    } else {
                        format!(
                            "checkpoint ({}.{}): open attribute table at LSN {table}, attribute names at LSN {}",
                            u32_at(&record.data, 0),
                            u32_at(&record.data, 4),
                            u64_at(&record.data, 0x18)
                        )
                    });
                }
            }
            Some(n) => {
                *counts.entry(operation(n.redo)).or_default() += 1;
                let entry = n.target_entry(cluster_size);
                out.insert("redo_operation".into(), json!(operation(n.redo)));
                out.insert("undo_operation".into(), json!(operation(n.undo)));
                out.insert("target_attribute".into(), json!(n.target_attribute));
                out.insert("target_vcn".into(), json!(n.target_vcn));
                out.insert(
                    "lcns".into(),
                    json!(n
                        .lcns
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join("|")),
                );
                out.insert("record_offset".into(), json!(n.record_offset));
                out.insert("attribute_offset".into(), json!(n.attribute_offset));
                out.insert("cluster_block_offset".into(), json!(n.cluster_block_offset));
                out.insert("redo_length".into(), json!(n.redo_length));
                out.insert("undo_length".into(), json!(n.undo_length));
                if let Some(entry) = entry {
                    out.insert("target_entry".into(), json!(entry));
                } else if let Some((target, inferred)) = targets.get(&i) {
                    out.insert(
                        "target_entry".into(),
                        json!(target.reference & 0xFFFF_FFFF_FFFF),
                    );
                    out.insert("target_sequence".into(), json!(target.reference >> 48));
                    out.insert(
                        "target_attribute_type".into(),
                        json!(attribute_type(target.kind)),
                    );
                    out.insert("target_attribute_name".into(), json!(target.name));
                    out.insert("target_inferred".into(), json!(inferred));
                }
                decode(n, entry, first_attribute, &mut decoded);
            }
        }
        out.insert("entry".into(), json!(decoded.entry));
        out.insert("sequence".into(), json!(decoded.sequence));
        out.insert("name".into(), json!(decoded.name));
        out.insert(
            "parent_entry".into(),
            json!(decoded.parent.map(|p| p & 0xFFFF_FFFF_FFFF)),
        );
        out.insert(
            "parent_sequence".into(),
            json!(decoded.parent.map(|p| p >> 48)),
        );
        if let Some(times) = decoded.times {
            for (field, t) in ["created", "modified", "record_changed", "accessed"]
                .iter()
                .zip(times)
            {
                out.insert(field.to_string(), json!(t));
            }
        }
        out.insert("size".into(), json!(decoded.size));
        out.insert("attributes".into(), json!(decoded.flags.map(flag_names)));
        out.insert("attribute_flags".into(), json!(decoded.flags));
        out.insert("attribute_type".into(), json!(decoded.attribute_type));
        out.insert("details".into(), json!(decoded.details));
        sink(Value::Object(out))?;
    }
    let mut operations: Vec<(String, u64)> = counts.into_iter().collect();
    operations.sort();
    Ok(json!({
        "source": source,
        "records": log.records.len(),
        "version": format!("{}.{}", log.major, log.minor),
        "page_size": log.page_size,
        "cluster_size": cluster_size,
        "cleanly_dismounted": log.clean,
        "operations": operations
            .into_iter()
            .map(|(name, count)| (name, json!(count)))
            .collect::<Map<String, Value>>(),
        "problems": problems.len(),
        "first_problems": problems.iter().take(50).collect::<Vec<_>>(),
    }))
}

fn decode(n: &Ntfs, entry: Option<u64>, first_attribute: u16, decoded: &mut Decoded) {
    match n.redo {
        OPEN_TABLE_DUMP => {
            decoded.details = Some("checkpoint: table of open attributes".into());
            return;
        }
        NAMES_DUMP => {
            decoded.details = Some("checkpoint: names of open attributes".into());
            return;
        }
        OPEN_ATTRIBUTE => {
            decoded.details = Some("attribute opened".into());
            return;
        }
        _ => {}
    }
    if let Some((record, _)) = n.file_record() {
        decoded.entry = entry;
        decode_file_record(record, decoded);
        return;
    }
    match n.redo {
        DEALLOCATE_FILE_RECORD => decoded.details = Some("file record freed".into()),
        CREATE_ATTRIBUTE if !n.redo_data.is_empty() => {
            decoded.entry = entry;
            decode_attribute(&n.redo_data, "attribute created", decoded);
        }
        DELETE_ATTRIBUTE if !n.undo_data.is_empty() => {
            decoded.entry = entry;
            decode_attribute(&n.undo_data, "attribute deleted", decoded);
        }
        ADD_INDEX_ROOT | ADD_INDEX_ALLOCATION if n.redo_data.len() >= 0x10 => {
            decode_index_entry(&n.redo_data, "folder index entry added", decoded)
        }
        DELETE_INDEX_ROOT | DELETE_INDEX_ALLOCATION if n.undo_data.len() >= 0x10 => {
            decode_index_entry(&n.undo_data, "folder index entry deleted", decoded)
        }
        UPDATE_NAME_ROOT | UPDATE_NAME_ALLOCATION if n.redo_data.len() >= 0x38 => {
            decode_name_update(&n.redo_data, &n.undo_data, decoded)
        }
        UPDATE_RESIDENT_VALUE => decode_resident_update(n, entry, first_attribute, decoded),
        _ => {}
    }
}

/// For each record that changes an open attribute, which one, and whether
/// that was taken from across missing records.
fn open_attributes(
    log: &Log,
    parsed: &[Option<Ntfs>],
    problems: &mut Vec<String>,
) -> HashMap<usize, (OpenAttribute, bool)> {
    let records = &log.records;
    let mut names_by_lsn: HashMap<u64, HashMap<u16, String>> = HashMap::new();
    for (i, n) in parsed.iter().enumerate() {
        if let Some(n) = n.as_ref().filter(|n| n.redo == NAMES_DUMP) {
            names_by_lsn.insert(records[i].lsn, attribute_names(&n.redo_data));
        }
    }
    let mut names_for: HashMap<u64, u64> = HashMap::new();
    let mut boundaries: Vec<u64> = Vec::new();
    for r in records.iter().filter(|r| r.kind == 2) {
        let table = if r.data.len() >= 0x40 {
            u64_at(&r.data, 0x10)
        } else {
            0
        };
        if table == 0 {
            boundaries.push(r.lsn);
        } else {
            names_for.entry(table).or_insert(u64_at(&r.data, 0x18));
        }
    }
    let mut dumps: Vec<u64> = names_by_lsn.keys().copied().collect();
    dumps.sort_unstable();
    let gap = (log.page_size as u64 * 64) / 8;
    for pair in records.windows(2) {
        if pair[1].lsn - pair[0].lsn > gap {
            boundaries.push(pair[1].lsn);
        }
    }
    boundaries.sort_unstable();
    let mount = |lsn: u64| boundaries.partition_point(|&b| b <= lsn);

    let mut definitions: HashMap<(usize, u16), Vec<OpenAttribute>> = HashMap::new();
    let mut by_index: HashMap<u16, Vec<OpenAttribute>> = HashMap::new();
    let add = |entry: OpenAttribute,
               definitions: &mut HashMap<(usize, u16), Vec<OpenAttribute>>,
               by_index: &mut HashMap<u16, Vec<OpenAttribute>>| {
        definitions
            .entry((mount(entry.defined_at), entry.index))
            .or_default()
            .push(entry.clone());
        by_index.entry(entry.index).or_default().push(entry);
    };
    for (i, n) in parsed.iter().enumerate() {
        let Some(n) = n else { continue };
        let lsn = records[i].lsn;
        if n.redo == OPEN_TABLE_DUMP {
            let names = match names_for.get(&lsn).filter(|&&l| l != 0) {
                Some(names_lsn) => names_by_lsn.get(names_lsn),
                None => {
                    let next = dumps.iter().find(|&&d| d > lsn).copied();
                    next.filter(|&d| mount(d) == mount(lsn))
                        .and_then(|d| names_by_lsn.get(&d))
                }
            };
            for mut entry in open_table(&n.redo_data, lsn, problems) {
                entry.name =
                    names.map(|names| names.get(&entry.index).cloned().unwrap_or_default());
                add(entry, &mut definitions, &mut by_index);
            }
        }
        if n.redo == OPEN_ATTRIBUTE
            && (n.redo_data.len() == ENTRY_V1 || n.redo_data.len() == ENTRY_V0)
        {
            let size = n.redo_data.len();
            let mut entry = open_attribute(n.target_attribute, &n.redo_data, 0, size, lsn, false);
            if size == ENTRY_V1 {
                entry.name = Some(if n.undo_data.len() >= 2 {
                    utf16(&n.undo_data[..n.undo_data.len() & !1])
                } else {
                    String::new()
                });
            }
            add(entry, &mut definitions, &mut by_index);
        }
    }
    // An attribute opened without a name (Windows 7) takes it from the next
    // checkpoint's table entry for the same attribute.
    for list in definitions.values_mut() {
        for i in 0..list.len() {
            if list[i].name.is_some() {
                continue;
            }
            let found = list[i + 1..]
                .iter()
                .find(|t| {
                    t.from_checkpoint
                        && t.name.is_some()
                        && t.reference == list[i].reference
                        && t.kind == list[i].kind
                })
                .and_then(|t| t.name.clone());
            list[i].name = found;
        }
    }
    let mut out = HashMap::new();
    for (i, n) in parsed.iter().enumerate() {
        let Some(n) = n else { continue };
        if n.target_attribute == 0 || NO_TARGET.contains(&n.redo) || n.on_file_record() {
            continue;
        }
        let lsn = records[i].lsn;
        match definitions.get(&(mount(lsn), n.target_attribute)) {
            Some(list) => {
                let found = list
                    .iter()
                    .take_while(|e| e.defined_at <= lsn)
                    .last()
                    .unwrap_or(&list[0]);
                out.insert(i, (found.clone(), false));
            }
            None => {
                if let Some(all) = by_index.get(&n.target_attribute) {
                    let found = all.iter().rfind(|e| e.defined_at <= lsn).unwrap_or(&all[0]);
                    out.insert(i, (found.clone(), true));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;
    const BITS: u32 = 44;
    const T0: u64 = 133_500_000_000_000_000;

    fn lsn_at(offset: usize) -> u64 {
        (1u64 << (64 - BITS)) | (offset as u64 >> 3)
    }

    /// Swaps each sector's last two bytes into the array at `usa`, as NTFS
    /// writes a page.
    fn protect(page: &mut [u8], usa: usize) {
        let count = page.len() / 512 + 1;
        page[4..6].copy_from_slice(&(usa as u16).to_le_bytes());
        page[6..8].copy_from_slice(&(count as u16).to_le_bytes());
        page[usa..usa + 2].copy_from_slice(&[0x5A, 0xA5]);
        for i in 1..count {
            let end = i * 512 - 2;
            page[usa + i * 2] = page[end];
            page[usa + i * 2 + 1] = page[end + 1];
            page[end..end + 2].copy_from_slice(&[0x5A, 0xA5]);
        }
    }

    fn restart(log_size: usize, current: u64) -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        p[..4].copy_from_slice(b"RSTR");
        p[16..20].copy_from_slice(&(PAGE as u32).to_le_bytes());
        p[20..24].copy_from_slice(&(PAGE as u32).to_le_bytes());
        p[24..26].copy_from_slice(&0x30u16.to_le_bytes());
        p[26..28].copy_from_slice(&1u16.to_le_bytes());
        p[28..30].copy_from_slice(&1u16.to_le_bytes());
        let a = 0x30;
        p[a..a + 8].copy_from_slice(&current.to_le_bytes());
        p[a + 8..a + 10].copy_from_slice(&1u16.to_le_bytes());
        p[a + 14..a + 16].copy_from_slice(&2u16.to_le_bytes());
        p[a + 16..a + 20].copy_from_slice(&BITS.to_le_bytes());
        p[a + 24..a + 32].copy_from_slice(&(log_size as u64).to_le_bytes());
        p[a + 36..a + 38].copy_from_slice(&0x30u16.to_le_bytes());
        p[a + 38..a + 40].copy_from_slice(&0x40u16.to_le_bytes());
        protect(&mut p, 0x1E);
        p
    }

    /// The NTFS part of a client record.
    struct Op {
        redo: u16,
        undo: u16,
        target_attribute: u16,
        record_offset: u16,
        attribute_offset: u16,
        vcn: i64,
        cbo: u16,
        redo_data: Vec<u8>,
        undo_data: Vec<u8>,
    }

    fn op(redo: u16, undo: u16) -> Op {
        Op {
            redo,
            undo,
            target_attribute: 0,
            record_offset: 0,
            attribute_offset: 0,
            vcn: 0,
            cbo: 0,
            redo_data: Vec::new(),
            undo_data: Vec::new(),
        }
    }

    fn client(o: &Op) -> Vec<u8> {
        let mut d = vec![0u8; NTFS_HEADER];
        let redo_at = NTFS_HEADER;
        let undo_at = redo_at + ((o.redo_data.len() + 7) & !7);
        d[0..2].copy_from_slice(&o.redo.to_le_bytes());
        d[2..4].copy_from_slice(&o.undo.to_le_bytes());
        d[4..6].copy_from_slice(&(redo_at as u16).to_le_bytes());
        d[6..8].copy_from_slice(&(o.redo_data.len() as u16).to_le_bytes());
        d[8..10].copy_from_slice(&(undo_at as u16).to_le_bytes());
        d[10..12].copy_from_slice(&(o.undo_data.len() as u16).to_le_bytes());
        d[12..14].copy_from_slice(&o.target_attribute.to_le_bytes());
        d[16..18].copy_from_slice(&o.record_offset.to_le_bytes());
        d[18..20].copy_from_slice(&o.attribute_offset.to_le_bytes());
        d[20..22].copy_from_slice(&o.cbo.to_le_bytes());
        d[22..24].copy_from_slice(&2u16.to_le_bytes());
        d[24..32].copy_from_slice(&o.vcn.to_le_bytes());
        d.extend(&o.redo_data);
        d.resize(undo_at, 0);
        d.extend(&o.undo_data);
        d
    }

    /// Writes records one after another from the first page of the log,
    /// running on into the next page as NTFS does.
    struct Writer {
        pages: Vec<Vec<u8>>,
        position: usize,
        start: usize,
        last: u64,
    }

    impl Writer {
        fn new(start: usize, count: usize) -> Writer {
            let pages = (0..count)
                .map(|_| {
                    let mut p = vec![0u8; PAGE];
                    p[..4].copy_from_slice(b"RCRD");
                    p
                })
                .collect();
            Writer {
                pages,
                position: start + 0x40,
                start,
                last: 0,
            }
        }

        fn put(&mut self, bytes: &[u8]) {
            let mut done = 0;
            while done < bytes.len() {
                let page = (self.position - self.start) / PAGE;
                let at = self.position % PAGE;
                let n = (PAGE - at).min(bytes.len() - done);
                self.pages[page][at..at + n].copy_from_slice(&bytes[done..done + n]);
                done += n;
                self.position += n;
                if self.position.is_multiple_of(PAGE) {
                    self.position += 0x40;
                }
            }
        }

        fn record(&mut self, kind: u32, transaction: u32, previous: u64, data: &[u8]) -> u64 {
            if PAGE - self.position % PAGE < HEADER {
                self.position = (self.position / PAGE + 1) * PAGE + 0x40;
            }
            let lsn = lsn_at(self.position);
            let mut h = vec![0u8; HEADER];
            h[..8].copy_from_slice(&lsn.to_le_bytes());
            h[8..16].copy_from_slice(&previous.to_le_bytes());
            h[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
            h[32..36].copy_from_slice(&kind.to_le_bytes());
            h[36..40].copy_from_slice(&transaction.to_le_bytes());
            self.put(&h);
            self.put(data);
            self.position = (self.position + 7) & !7;
            self.last = lsn;
            lsn
        }

        fn finish(mut self) -> Vec<Vec<u8>> {
            for p in &mut self.pages {
                p[8..16].copy_from_slice(&self.last.to_le_bytes());
                p[32..40].copy_from_slice(&self.last.to_le_bytes());
                protect(p, 0x28);
            }
            self.pages
        }
    }

    fn file_name_value(parent: u64, name: &str) -> Vec<u8> {
        let mut v = vec![0u8; 0x42];
        v[..8].copy_from_slice(&parent.to_le_bytes());
        for i in 0..4 {
            v[8 + 8 * i..16 + 8 * i].copy_from_slice(&(T0 + i as u64 * 10_000).to_le_bytes());
        }
        v[0x30..0x38].copy_from_slice(&5u64.to_le_bytes());
        v[0x38..0x3C].copy_from_slice(&0x20u32.to_le_bytes());
        v[0x40] = name.encode_utf16().count() as u8;
        v[0x41] = 1;
        v.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        v
    }

    fn resident(kind: u32, value: &[u8]) -> Vec<u8> {
        let length = (0x18 + value.len() + 7) & !7;
        let mut a = vec![0u8; length];
        a[..4].copy_from_slice(&kind.to_le_bytes());
        a[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x18..0x18 + value.len()].copy_from_slice(value);
        a
    }

    fn file_record(number: u32) -> Vec<u8> {
        let mut r = vec![0u8; 0x38];
        r[..4].copy_from_slice(b"FILE");
        r[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
        r[0x2C..0x30].copy_from_slice(&number.to_le_bytes());
        let mut si = vec![0u8; 0x48];
        for i in 0..4 {
            si[8 * i..8 * i + 8].copy_from_slice(&(T0 + 1_000_000 * i as u64).to_le_bytes());
        }
        si[0x20..0x24].copy_from_slice(&0x2u32.to_le_bytes());
        r.extend(resident(0x10, &si));
        r.extend(resident(0x30, &file_name_value(40 | (1 << 48), "doc.txt")));
        r.extend(resident(0x80, b"hello"));
        r.extend(0xFFFF_FFFFu32.to_le_bytes());
        r.resize(1024, 0);
        r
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

    fn log() -> Vec<u8> {
        let start = 4 * PAGE;
        let mut w = Writer::new(start, 4);
        // A checkpoint with no tables.
        w.record(2, 0, 0, &[0u8; 0x40]);
        // The table of open attributes: folder 40's $I30 index records at
        // place 0x18, and its names.
        let mut table = vec![0u8; 0x18 + ENTRY_V1];
        table[0..2].copy_from_slice(&(ENTRY_V1 as u16).to_le_bytes());
        table[2..4].copy_from_slice(&1u16.to_le_bytes());
        table[0x18..0x1C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        table[0x18 + 8..0x18 + 12].copy_from_slice(&0xA0u32.to_le_bytes());
        table[0x18 + 0x10..0x18 + 0x18].copy_from_slice(&(40u64 | (1 << 48)).to_le_bytes());
        let mut dump = op(OPEN_TABLE_DUMP, 0);
        dump.redo_data = table;
        w.record(1, 0, 0, &client(&dump));
        let mut names = vec![0x18, 0, 8, 0];
        names.extend("$I30".encode_utf16().flat_map(u16::to_le_bytes));
        names.extend([0, 0, 0, 0, 0, 0]);
        let mut dump = op(NAMES_DUMP, 0);
        dump.redo_data = names;
        w.record(1, 0, 0, &client(&dump));
        // File record 50 written: entry 50 is at cluster 12, sector 4.
        let mut init = op(INITIALIZE_FILE_RECORD, 0);
        init.redo_data = file_record(50);
        init.vcn = 12;
        init.cbo = 4;
        let first = w.record(1, 7, 0, &client(&init));
        // Its name added to folder 40's index.
        let mut add = op(ADD_INDEX_ALLOCATION, DELETE_INDEX_ALLOCATION);
        add.redo_data = index_entry(50 | (3 << 48), &file_name_value(40 | (1 << 48), "doc.txt"));
        add.target_attribute = 0x18;
        w.record(1, 7, first, &client(&add));
        // Its times set back.
        let mut stomp = op(UPDATE_RESIDENT_VALUE, UPDATE_RESIDENT_VALUE);
        stomp.record_offset = 0x38;
        stomp.attribute_offset = 0x18;
        stomp.vcn = 12;
        stomp.cbo = 4;
        stomp.redo_data = [T0 - 1_000_000_000_000_000u64; 4]
            .iter()
            .flat_map(|t| t.to_le_bytes())
            .collect();
        stomp.undo_data = [T0; 4].iter().flat_map(|t| t.to_le_bytes()).collect();
        w.record(1, 8, 0, &client(&stomp));
        // A record long enough to run on into the next page.
        let mut long = op(0x08, 0x08);
        long.redo_data = vec![0x33; 6000];
        long.target_attribute = 0x18;
        w.record(1, 9, 0, &client(&long));
        let last = w.last;
        let pages = w.finish();
        let log_size = start + pages.len() * PAGE;
        let mut out = restart(log_size, last);
        out.extend(restart(log_size, last));
        out.extend(vec![0u8; 2 * PAGE]);
        for p in pages {
            out.extend(p);
        }
        out
    }

    fn parse(bytes: Vec<u8>) -> (Vec<Value>, Value) {
        let mut entries = Vec::new();
        let summary = NtfsLogFile
            .parse_each(&[SourceFile::from_bytes(r"C:\$LogFile", bytes)], &mut |e| {
                entries.push(e);
                Ok(())
            })
            .unwrap();
        (entries, summary)
    }

    #[test]
    fn each_record_is_read_and_its_data_said() {
        let (entries, summary) = parse(log());
        assert_eq!(entries.len(), 7, "{summary}");
        let lsns: Vec<u64> = entries.iter().map(|e| e["lsn"].as_u64().unwrap()).collect();
        assert!(lsns.windows(2).all(|w| w[0] < w[1]), "in LSN order");
        assert_eq!(entries[0]["record_type"], "ClientRestart");
        assert!(entries[0]["details"]
            .as_str()
            .unwrap()
            .contains("checkpoint"));
        let init = &entries[3];
        assert_eq!(init["redo_operation"], "InitializeFileRecordSegment");
        assert_eq!(init["target_entry"], 50);
        assert_eq!(init["entry"], 50);
        assert_eq!(init["sequence"], 3);
        assert_eq!(init["name"], "doc.txt");
        assert_eq!(init["parent_entry"], 40);
        assert_eq!(init["size"], 5);
        assert_eq!(init["created"], filetime_ms(T0), "the file's own times");
        assert_eq!(init["attributes"], "hidden");
        let add = &entries[4];
        assert_eq!(add["redo_operation"], "AddIndexEntryAllocation");
        assert_eq!(add["entry"], 50);
        assert_eq!(add["name"], "doc.txt");
        assert_eq!(add["target_entry"], 40);
        assert_eq!(add["target_attribute_type"], "$INDEX_ALLOCATION");
        assert_eq!(add["target_attribute_name"], "$I30");
        assert_eq!(add["target_inferred"], false);
        assert_eq!(add["transaction_first_lsn"], init["lsn"]);
        let stomp = &entries[5];
        assert_eq!(stomp["entry"], 50);
        assert_eq!(stomp["attribute_type"], "$STANDARD_INFORMATION");
        assert_eq!(stomp["created"], filetime_ms(T0 - 1_000_000_000_000_000));
        let details = stomp["details"].as_str().unwrap();
        assert!(
            details.contains("times changed") && details.contains("before"),
            "{details}"
        );
        let long = &entries[6];
        assert_eq!(long["truncated"], false);
        assert_eq!(long["redo_length"], 6000);
        assert_eq!(summary["logs"][0]["cluster_size"], 4096);
        assert_eq!(summary["logs"][0]["problems"], 0, "{summary}");
        assert_eq!(summary["logs"][0]["cleanly_dismounted"], true);
    }

    #[test]
    fn a_record_cut_off_by_a_missing_page_is_said_to_be() {
        let mut bytes = log();
        // The page the long record runs on into is no longer a page of
        // records.
        let (entries, _) = parse(bytes.clone());
        let start = entries.last().unwrap()["offset"].as_u64().unwrap() as usize;
        let next = (start / PAGE + 1) * PAGE;
        bytes[next..next + 4].copy_from_slice(b"XXXX");
        let (entries, summary) = parse(bytes);
        let long = entries.last().unwrap();
        assert_eq!(long["truncated"], true);
        assert!(summary["logs"][0]["problems"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn a_log_that_cannot_be_read_says_why() {
        let (entries, summary) = parse(vec![0xFF; 0x2000]);
        assert!(entries.is_empty());
        assert!(summary["logs"][0]["not_read"]
            .as_str()
            .unwrap()
            .contains("0xFF"));
        let (_, summary) = parse(vec![0; 0x2000]);
        assert!(summary["logs"][0]["not_read"]
            .as_str()
            .unwrap()
            .contains("restart page"));
    }

    #[test]
    fn the_cluster_size_is_found_from_the_file_records_logged() {
        // The same log, but entry 50 is at cluster 25 of 2048 bytes.
        let mut init = op(INITIALIZE_FILE_RECORD, 0);
        init.redo_data = file_record(50);
        init.vcn = 25;
        init.cbo = 0;
        let mut w = Writer::new(4 * PAGE, 2);
        w.record(1, 1, 0, &client(&init));
        let last = w.last;
        let pages = w.finish();
        let size = 4 * PAGE + pages.len() * PAGE;
        let mut bytes = restart(size, last);
        bytes.extend(restart(size, last));
        bytes.extend(vec![0u8; 2 * PAGE]);
        for p in pages {
            bytes.extend(p);
        }
        let (entries, summary) = parse(bytes);
        assert_eq!(summary["logs"][0]["cluster_size"], 2048);
        assert_eq!(entries[0]["target_entry"], 50);
    }
}
