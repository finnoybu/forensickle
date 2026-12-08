//! The NTFS change journal (`$Extend\$UsnJrnl:$J`), one entry for each
//! record in it.
//!
//! Every NTFS volume keeps a journal of what was done to its files: each
//! create, write, rename, delete and change of attributes or permissions
//! adds a record saying which file, when, and what kind of change. The file
//! table (`mft_system`, `mft_data`) says what is on the volume now; the
//! journal says what happened to it, including to files that are gone and
//! whose record in the table has been used again.
//!
//! The journal only ever grows at its end, and Windows gives the oldest
//! part back to the volume as it goes. So the file is as long as everything
//! ever written to it, usually gigabytes, but only the last stretch (tens
//! of megabytes as a rule) holds anything. What is collected starts where
//! the kept part starts; a record's `usn` is its place in the whole
//! journal, whatever was passed over.
//!
//! A record names the file by its own name and by the number of the folder
//! it is in, not by a full path. The folder's path is found by looking that
//! number up in the file table.
//!
//! Field notes:
//!
//!   source           the journal the record was read from
//!   offset           where the record starts in the bytes collected
//!   usn              the record's number: its place in the whole journal.
//!                    A file's record in the file table carries the usn of
//!                    the last change made to it
//!   timestamp        when the change was made
//!   name             the file's name at the time, without its folder
//!   extension        the name's extension
//!   entry, sequence  the file's record in the file table, and how many
//!                    times that record had been used: the two together
//!                    identify one file, and match `entry` and `sequence`
//!                    in the file table while the file is still there
//!   parent_entry, parent_sequence
//!                    the same for the folder the file was in
//!   reasons          what was done, in words. Changes gather while a file
//!                    is open, so a record often lists several; `close`
//!                    marks the last record of one use of the file
//!   reason_flags     the same, as the number stored
//!   attributes       the file's attributes at the time, in words
//!   attribute_flags  the same, as the number stored
//!   source_info      set when the change was made by Windows itself or by
//!                    a replication or cloud sync service and not by a user
//!                    or program acting on the file's contents
//!   security_id      which of the volume's security descriptors applied
//!   version          the layout the record is written in: 2.0 as a rule,
//!                    3.0 where the volume uses 128-bit file identifiers
//!   length           the record's size in bytes
//!
//! Version 4 records carry no name: they list which parts of a file a
//! change touched, on volumes where range tracking has been turned on. They
//! are counted and not reported.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime_ms;
use crate::mft::{extension, flag_names};
use crate::{ParseError, Parser, SourceFile};

/// `usn_journal_system` reads the journal of the volume Windows is on,
/// `usn_journal_data` those of the other volumes. The parsing is the same.
pub struct UsnJournal(pub &'static str);

const FIELDS: [&str; 18] = [
    "source",
    "offset",
    "usn",
    "timestamp",
    "name",
    "extension",
    "entry",
    "sequence",
    "parent_entry",
    "parent_sequence",
    "reasons",
    "reason_flags",
    "attributes",
    "attribute_flags",
    "source_info",
    "security_id",
    "version",
    "length",
];

/// Records are laid out in pages of this size: none crosses from one to
/// the next, and the rest of a page is zeros where the next record did not
/// fit.
const PAGE: u64 = 0x1000;
/// The fixed part of a version 2 record with no name, and the longest a
/// record with a 255-character name can be.
const SMALLEST: usize = 0x38;
const LARGEST: usize = 0x260;

const FILE_CREATE: u32 = 0x100;
const FILE_DELETE: u32 = 0x200;
const RENAME_OLD_NAME: u32 = 0x1000;
const RENAME_NEW_NAME: u32 = 0x2000;
const CLOSE: u32 = 0x8000_0000;

const REASONS: [(u32, &str); 23] = [
    (0x1, "data_overwrite"),
    (0x2, "data_extend"),
    (0x4, "data_truncation"),
    (0x10, "named_data_overwrite"),
    (0x20, "named_data_extend"),
    (0x40, "named_data_truncation"),
    (FILE_CREATE, "file_create"),
    (FILE_DELETE, "file_delete"),
    (0x400, "ea_change"),
    (0x800, "security_change"),
    (RENAME_OLD_NAME, "rename_old_name"),
    (RENAME_NEW_NAME, "rename_new_name"),
    (0x4000, "indexable_change"),
    (0x8000, "basic_info_change"),
    (0x1_0000, "hard_link_change"),
    (0x2_0000, "compression_change"),
    (0x4_0000, "encryption_change"),
    (0x8_0000, "object_id_change"),
    (0x10_0000, "reparse_point_change"),
    (0x20_0000, "stream_change"),
    (0x40_0000, "transacted_change"),
    (0x80_0000, "integrity_change"),
    (CLOSE, "close"),
];

const SOURCES: [(u32, &str); 4] = [
    (0x1, "data_management"),
    (0x2, "auxiliary_data"),
    (0x4, "replication_management"),
    (0x8, "client_replication_management"),
];

/// The names of the bits set in `flags`. A bit with no name is given as
/// its number, so that nothing stored goes unreported.
fn names(flags: u32, known: &[(u32, &str)]) -> String {
    let mut parts: Vec<String> = known
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| name.to_string())
        .collect();
    let unknown = known.iter().fold(flags, |left, (bit, _)| left & !bit);
    if unknown != 0 {
        parts.push(format!("0x{unknown:x}"));
    }
    parts.join(", ")
}

impl Parser for UsnJournal {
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
            let io = |e: std::io::Error| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let mut window = Window::new(source.open().map_err(io)?);
            let mut position = 0u64;
            while window.has(position, 8).map_err(io)? {
                let head = window.at(position, 8);
                let length = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
                let major = u16::from_le_bytes([head[4], head[5]]);
                if length == 0 {
                    // The rest of a page the next record did not fit in, or
                    // a stretch nothing was ever written to. A page of
                    // nothing is passed in one step; otherwise records
                    // start every eight bytes.
                    let page_left = (PAGE - position % PAGE) as usize;
                    if window.has(position, page_left).map_err(io)?
                        && window.at(position, page_left).iter().all(|&b| b == 0)
                    {
                        position += page_left as u64;
                    } else {
                        position += 8;
                    }
                    continue;
                }
                let sound = (SMALLEST..=LARGEST).contains(&length)
                    && length.is_multiple_of(8)
                    && matches!(major, 2..=4)
                    && window.has(position, length).map_err(io)?;
                if !sound {
                    // Not a record: whatever this is, the next page starts
                    // with one.
                    totals.skipped += 1;
                    position = (position / PAGE + 1) * PAGE;
                    continue;
                }
                if major == 4 {
                    totals.ranges += 1;
                } else {
                    match entry(window.at(position, length), position, &source.original_path) {
                        Some(entry) => {
                            totals.count(&entry);
                            sink(entry)?;
                        }
                        None => totals.damaged += 1,
                    }
                }
                position += length as u64;
            }
        }
        Ok(json!({
            "records": totals.records,
            "files_created": totals.created,
            "files_deleted": totals.deleted,
            "renames": totals.renamed,
            "closes": totals.closed,
            "range_tracking_records": totals.ranges,
            "damaged_records": totals.damaged,
            "pages_skipped_as_unreadable": totals.skipped,
        }))
    }
}

#[derive(Default)]
struct Totals {
    records: u64,
    created: u64,
    deleted: u64,
    renamed: u64,
    closed: u64,
    ranges: u64,
    damaged: u64,
    skipped: u64,
}

impl Totals {
    fn count(&mut self, entry: &Value) {
        let reasons = entry["reason_flags"].as_u64().unwrap_or(0) as u32;
        // Each use of a file ends in a record that says `close` and
        // repeats what was done, so those are the ones counted.
        self.records += 1;
        if reasons & CLOSE == 0 {
            return;
        }
        self.closed += 1;
        self.created += u64::from(reasons & FILE_CREATE != 0);
        self.deleted += u64::from(reasons & FILE_DELETE != 0);
        self.renamed += u64::from(reasons & RENAME_NEW_NAME != 0);
    }
}

/// One version 2 or 3 record as an entry. `None` if it is too short to
/// hold what its version says it does.
fn entry(record: &[u8], offset: u64, source: &str) -> Option<Value> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(record.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(record.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    let (major, minor) = (u16_at(4)?, u16_at(6)?);
    // Version 3 names a file by sixteen bytes where version 2 uses eight;
    // on NTFS the first eight are the same reference.
    let (reference, extra) = match major {
        2 => (8, 0),
        3 => (16, 16),
        _ => return None,
    };
    let file = u64_at(8)?;
    let parent = u64_at(8 + reference)?;
    let usn = u64_at(24 + extra)?;
    let ticks = u64_at(32 + extra)?;
    let reasons = u32_at(40 + extra)?;
    let source_info = u32_at(44 + extra)?;
    let security_id = u32_at(48 + extra)?;
    let attributes = u32_at(52 + extra)?;
    let name_length = u16_at(56 + extra)? as usize;
    let name_at = u16_at(58 + extra)? as usize;
    // A name that runs past the record is cut to what is there.
    let name = record.get(name_at..).map_or(String::new(), |rest| {
        let rest = &rest[..name_length.min(rest.len())];
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    });
    // A time past the year 9999 is not one, and neither is zero.
    let timestamp =
        (ticks != 0 && ticks <= 2_650_467_743_999_999_999).then(|| filetime_ms(ticks));
    Some(json!({
        "source": source,
        "offset": offset,
        "usn": usn,
        "timestamp": timestamp,
        "extension": extension(&name),
        "name": name,
        "entry": file & 0xFFFF_FFFF_FFFF,
        "sequence": file >> 48,
        "parent_entry": parent & 0xFFFF_FFFF_FFFF,
        "parent_sequence": parent >> 48,
        "reasons": names(reasons, &REASONS),
        "reason_flags": reasons,
        "attributes": flag_names(attributes),
        "attribute_flags": attributes,
        "source_info": (source_info != 0).then(|| names(source_info, &SOURCES)),
        "security_id": security_id,
        "version": format!("{major}.{minor}"),
        "length": record.len(),
    }))
}

/// The stretch of a source being looked at. A journal is read from start to
/// end and never held whole.
struct Window<R> {
    reader: R,
    buffer: Vec<u8>,
    /// Where in the source `buffer` starts.
    start: u64,
    ended: bool,
}

/// How much is read at a time.
const STEP: usize = 1 << 20;

impl<R: Read> Window<R> {
    fn new(reader: R) -> Self {
        Window {
            reader,
            buffer: Vec::with_capacity(2 * STEP),
            start: 0,
            ended: false,
        }
    }

    /// Whether the source has `count` bytes at `position`, reading on as
    /// far as that takes. Positions only ever go forward.
    fn has(&mut self, position: u64, count: usize) -> std::io::Result<bool> {
        let from = (position - self.start) as usize;
        if from + count <= self.buffer.len() {
            return Ok(true);
        }
        // What has been passed is let go before more is read.
        let passed = from.min(self.buffer.len());
        self.buffer.drain(..passed);
        self.start += passed as u64;
        let from = (position - self.start) as usize;
        while !self.ended && self.buffer.len() < from + count {
            let had = self.buffer.len();
            self.buffer.resize(had + STEP, 0);
            let got = self.reader.read(&mut self.buffer[had..])?;
            self.buffer.truncate(had + got);
            self.ended = got == 0;
        }
        Ok(from + count <= self.buffer.len())
    }

    /// The bytes `has` said are there.
    fn at(&self, position: u64, count: usize) -> &[u8] {
        let from = (position - self.start) as usize;
        &self.buffer[from..from + count]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_with_no_time_has_none() {
        let mut bytes = record(2, 0x1000, "report.docx", 0x100);
        bytes[32..40].fill(0);
        let (entries, _) = parse(bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["timestamp"], Value::Null);
        assert_eq!(entries[0]["name"], "report.docx");
    }

    /// A record as Windows writes one.
    fn record(major: u16, usn: u64, name: &str, reasons: u32) -> Vec<u8> {
        let extra = if major == 3 { 16 } else { 0 };
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let fixed = 60 + extra;
        let length = (fixed + name.len()).div_ceil(8) * 8;
        let mut out = vec![0u8; length];
        out[0..4].copy_from_slice(&(length as u32).to_le_bytes());
        out[4..6].copy_from_slice(&major.to_le_bytes());
        // Record 0x1234 on its third use, in folder 5 on its fifth.
        out[8..16].copy_from_slice(&(0x1234u64 | 3 << 48).to_le_bytes());
        let parent = 8 + if major == 3 { 16 } else { 8 };
        out[parent..parent + 8].copy_from_slice(&(5u64 | 5 << 48).to_le_bytes());
        out[24 + extra..32 + extra].copy_from_slice(&usn.to_le_bytes());
        // 2024-01-02 03:04:05.678 UTC.
        let ticks = (1_704_164_645_678u64 + 11_644_473_600_000) * 10_000;
        out[32 + extra..40 + extra].copy_from_slice(&ticks.to_le_bytes());
        out[40 + extra..44 + extra].copy_from_slice(&reasons.to_le_bytes());
        out[48 + extra..52 + extra].copy_from_slice(&0x2A1u32.to_le_bytes());
        out[52 + extra..56 + extra].copy_from_slice(&0x22u32.to_le_bytes());
        out[56 + extra..58 + extra].copy_from_slice(&(name.len() as u16).to_le_bytes());
        out[58 + extra..60 + extra].copy_from_slice(&(fixed as u16).to_le_bytes());
        out[fixed..fixed + name.len()].copy_from_slice(&name);
        out
    }

    fn parse(bytes: Vec<u8>) -> (Vec<Value>, Value) {
        let source = SourceFile::from_bytes(r"C:\$Extend\$UsnJrnl:$J", bytes);
        let mut entries = Vec::new();
        let summary = UsnJournal("usn_journal_system")
            .parse_each(&[source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("usn_journal_system", &FIELDS, &entries);
        (entries, summary)
    }

    #[test]
    fn a_record_is_read_field_by_field() {
        let (entries, summary) = parse(record(2, 0x1000, "report.docx", 0x8000_0102));
        assert_eq!(
            entries,
            vec![json!({
                "source": r"C:\$Extend\$UsnJrnl:$J",
                "offset": 0,
                "usn": 0x1000,
                "timestamp": 1_704_164_645_678i64,
                "name": "report.docx",
                "extension": ".docx",
                "entry": 0x1234,
                "sequence": 3,
                "parent_entry": 5,
                "parent_sequence": 5,
                "reasons": "data_extend, file_create, close",
                "reason_flags": 0x8000_0102u32,
                "attributes": "hidden, archive",
                "attribute_flags": 0x22,
                "source_info": null,
                "security_id": 0x2A1,
                "version": "2.0",
                "length": 88,
            })]
        );
        assert_eq!(summary["records"], 1);
        assert_eq!(summary["files_created"], 1);
        assert_eq!(summary["files_deleted"], 0);
    }

    #[test]
    fn records_are_found_across_pages_padding_and_an_empty_start() {
        let mut journal = vec![0u8; 3 * PAGE as usize];
        // An empty first page, as a journal whose start was given back
        // reads; then two records, zeros to the end of the page, and one
        // more on the next page after eight bytes of nothing.
        let (first, second, third) = (
            record(2, 0x1000, "a.txt", FILE_CREATE),
            record(3, 0x1050, "b.txt", FILE_DELETE | CLOSE),
            record(2, 0x2008, "c", RENAME_NEW_NAME | CLOSE),
        );
        let at = PAGE as usize;
        journal[at..at + first.len()].copy_from_slice(&first);
        let next = at + first.len();
        journal[next..next + second.len()].copy_from_slice(&second);
        let last = 2 * at + 8;
        journal[last..last + third.len()].copy_from_slice(&third);

        let (entries, summary) = parse(journal);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["offset"].as_u64().unwrap(),
                    e["name"].as_str().unwrap(),
                    e["version"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            vec![
                (PAGE, "a.txt", "2.0"),
                (PAGE + first.len() as u64, "b.txt", "3.0"),
                (2 * PAGE + 8, "c", "2.0"),
            ]
        );
        // The version 3 record's wider identifiers are read as the same
        // file and folder.
        assert_eq!(entries[1]["entry"], 0x1234);
        assert_eq!(entries[1]["parent_entry"], 5);
        assert_eq!(entries[1]["usn"], 0x1050);
        assert_eq!(entries[2]["extension"], Value::Null);
        // An open file's record is not counted as a file created: the one
        // that closes it is.
        assert_eq!(summary["files_created"], 0);
        assert_eq!(summary["files_deleted"], 1);
        assert_eq!(summary["renames"], 1);
        assert_eq!(summary["closes"], 2);
    }

    #[test]
    fn what_is_not_a_record_costs_only_its_page() {
        let mut journal = vec![0u8; 2 * PAGE as usize];
        let good = record(2, 0x10, "kept.txt", CLOSE);
        journal[..good.len()].copy_from_slice(&good);
        // A length no record has, right after it.
        let junk = good.len();
        journal[junk..junk + 4].copy_from_slice(&0x1000_0001u32.to_le_bytes());
        // A record further down the same page is lost with it.
        let lost = record(2, 0x20, "lost.txt", CLOSE);
        journal[0x800..0x800 + lost.len()].copy_from_slice(&lost);
        // Range tracking records have no name and are only counted.
        let mut ranges = record(2, 0x30, "", 0);
        ranges[4..6].copy_from_slice(&4u16.to_le_bytes());
        let at = PAGE as usize;
        journal[at..at + ranges.len()].copy_from_slice(&ranges);
        let after = record(2, 0x40, "after.txt", CLOSE);
        let next = at + ranges.len();
        journal[next..next + after.len()].copy_from_slice(&after);
        // And the journal ends partway through a record.
        journal.truncate(next + after.len() + 16);
        journal[next + after.len()..][..4].copy_from_slice(&0x60u32.to_le_bytes());
        journal[next + after.len() + 4..][..2].copy_from_slice(&2u16.to_le_bytes());

        let (entries, summary) = parse(journal);
        let named: Vec<_> = entries
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(named, vec!["kept.txt", "after.txt"]);
        assert_eq!(summary["range_tracking_records"], 1);
        assert_eq!(summary["pages_skipped_as_unreadable"], 2);
    }

    #[test]
    fn flags_are_named_and_unknown_ones_are_not_dropped() {
        assert_eq!(names(0x8000_2000, &REASONS), "rename_new_name, close");
        assert_eq!(names(0x0100_0100, &REASONS), "file_create, 0x1000000");
        assert_eq!(
            names(0x9, &SOURCES),
            "data_management, client_replication_management"
        );
        // A name the record cuts short is read as far as it goes.
        let mut cut = record(2, 0x10, "abcdef", 0);
        let length = cut.len();
        cut[56..58].copy_from_slice(&400u16.to_le_bytes());
        let read = entry(&cut, 0, "x").unwrap();
        assert_eq!(
            read["name"].as_str().unwrap().chars().count(),
            (length - 60) / 2
        );
        assert!(read["name"].as_str().unwrap().starts_with("abcdef"));
        // A record too short for its version is not one.
        assert!(entry(&record(3, 0x10, "", 0)[..0x38], 0, "x").is_none());
    }

    #[test]
    fn a_journal_larger_than_one_read_is_read_through() {
        // Enough records to fill several megabytes, each page packed.
        let one = record(2, 0, "some-file-name.log", CLOSE);
        let per_page = PAGE as usize / one.len();
        let pages = 3 * STEP / PAGE as usize + 7;
        let mut journal = vec![0u8; pages * PAGE as usize];
        for page in 0..pages {
            for slot in 0..per_page {
                let at = page * PAGE as usize + slot * one.len();
                journal[at..at + one.len()].copy_from_slice(&one);
                journal[at + 24..at + 32].copy_from_slice(&(at as u64).to_le_bytes());
            }
        }
        let (entries, _) = parse(journal);
        assert_eq!(entries.len(), pages * per_page);
        assert!(entries.iter().all(|e| e["usn"] == e["offset"]));
    }
}
