//! Registry hive reader.
//!
//! Reads a hive file as Windows writes it to disk ("regf"), with no call to
//! the registry API, so the same code reads a hive on any platform and never
//! depends on the hive being loaded.
//!
//! A live hive is rarely whole on disk. Windows writes changes to the
//! transaction logs beside it (`.LOG1`, `.LOG2`) first and folds them into
//! the hive later, so a hive collected from a running system can be hours
//! behind. `Hive::load` takes the logs too and replays them over the hive in
//! memory, which is what Windows itself does when it next loads the hive.
//! `Replay` says what was done, so a result can state which data it rests on.
//!
//! Every offset read from the hive is checked before it is followed. A
//! damaged or hostile hive produces an error or a shorter answer, never a
//! panic or an endless loop.

use std::collections::{HashMap, HashSet};

/// Size of the header block that starts a hive and a log.
const BASE: usize = 4096;
/// Size of the sectors a log is written in.
const SECTOR: usize = 512;
/// A hive's contents are written in pages of this size.
#[cfg(test)]
const PAGE: usize = 4096;
/// The largest value data held in one cell. Larger data is split.
const BIG_DATA_SEGMENT: usize = 16344;
/// Lists of subkey lists do not nest deeply in a real hive.
const MAX_LIST_DEPTH: u32 = 8;
/// Windows' seed for the hashes that guard a log entry.
const LOG_HASH_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HiveError {
    #[error("not a registry hive: {0}")]
    NotAHive(&'static str),
    #[error("the hive is damaged: {0}")]
    Damaged(String),
}

fn damaged(what: impl Into<String>) -> HiveError {
    HiveError::Damaged(what.into())
}

/// What replaying the transaction logs did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    /// The hive on disk was missing changes that only the logs held.
    pub needed: bool,
    /// The logs that changes were taken from, in the order applied.
    pub applied: Vec<AppliedLog>,
    /// Why a log that was given was not used, or why replay stopped.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedLog {
    pub name: String,
    pub entries: u32,
    pub first_sequence: u32,
    pub last_sequence: u32,
}

impl Replay {
    /// True when the hive needed its logs and did not get all it needed, so
    /// what was read may be behind what the system had.
    pub fn incomplete(&self) -> bool {
        self.needed && self.applied.is_empty()
    }
}

/// A hive's contents: everything after the header block.
///
/// A hive given outright holds them as one run of bytes, changed in place
/// by its logs. A hive given bytes that someone else holds as well reads
/// them where they are, so that a hive of hundreds of megabytes is not
/// held twice to be read. What its logs change is then held apart, a whole
/// bin at a time: a cell never crosses from one bin to the next, so every
/// cell is still one run of bytes, in the shared file or in a changed bin.
enum Bins {
    Owned(Vec<u8>),
    Shared {
        file: std::sync::Arc<Vec<u8>>,
        len: usize,
        /// The stretches a log changed, each with where it starts, in
        /// order and apart from one another.
        changed: Vec<(usize, Vec<u8>)>,
    },
}

impl Bins {
    fn len(&self) -> usize {
        match self {
            Bins::Owned(bins) => bins.len(),
            Bins::Shared { len, .. } => *len,
        }
    }

    /// The bytes in `range`, where the hive has them as one run.
    fn get(&self, range: std::ops::Range<usize>) -> Option<&[u8]> {
        match self {
            Bins::Owned(bins) => bins.get(range),
            Bins::Shared { file, len, changed } => {
                if range.start > range.end || range.end > *len {
                    return None;
                }
                let next = changed.partition_point(|(start, _)| *start <= range.start);
                if let Some((start, bytes)) = next.checked_sub(1).map(|i| &changed[i]) {
                    if range.start < start + bytes.len() {
                        return bytes.get(range.start - start..range.end - start);
                    }
                }
                if changed
                    .get(next)
                    .is_some_and(|(start, _)| range.end > *start)
                {
                    return None;
                }
                file.get(BASE + range.start..BASE.checked_add(range.end)?)
            }
        }
    }

    fn u32_at(&self, at: usize) -> Option<u32> {
        u32_at(self.get(at..at.checked_add(4)?)?, 0)
    }
}

/// Stretches put in order, with those that touch or overlap made one.
fn merged(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.retain(|(start, end)| start < end);
    spans.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// The stretches `spans` of a hive's contents as they are once `writes`
/// have been made in order: `base` where nothing was written, and nothing
/// but zeros past its end.
fn filled(
    base: &[u8],
    spans: &[(usize, usize)],
    writes: &[(usize, &[u8])],
) -> Vec<(usize, Vec<u8>)> {
    let mut out: Vec<(usize, Vec<u8>)> = spans
        .iter()
        .map(|&(start, end)| {
            let mut bytes = vec![0u8; end - start];
            if start < base.len() {
                let have = base.len().min(end) - start;
                bytes[..have].copy_from_slice(&base[start..start + have]);
            }
            (start, bytes)
        })
        .collect();
    for (offset, page) in writes {
        let Some(at) = out
            .partition_point(|(start, _)| start <= offset)
            .checked_sub(1)
        else {
            continue;
        };
        let (start, bytes) = &mut out[at];
        let from = offset - *start;
        if from < bytes.len() {
            let take = page.len().min(bytes.len() - from);
            bytes[from..from + take].copy_from_slice(&page[..take]);
        }
    }
    out
}

/// What has to be held apart of a shared hive for `writes` to be made to
/// it: every bin a write touches, whole, as it is after them. `len` is how
/// much the hive holds once they are made. `None` where the bins cannot be
/// told apart (the hive is damaged) or most of the hive is touched: the
/// hive is then copied whole, as one given outright is.
fn held_apart(
    file: &std::sync::Arc<Vec<u8>>,
    writes: &[(usize, &[u8])],
    len: usize,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let base = &file[BASE..];
    let dirty = merged(
        writes
            .iter()
            .map(|(offset, page)| (*offset, offset + page.len()))
            .collect(),
    );
    if dirty.is_empty() {
        return Some(Vec::new());
    }
    // The hive as it is after the writes, to find where its bins now are.
    let after = Bins::Shared {
        file: file.clone(),
        len,
        changed: filled(base, &dirty, writes),
    };
    let mut apart = Vec::new();
    let mut bin = 0usize;
    while bin < len {
        let head = after.get(bin..bin.checked_add(12)?)?;
        let size = u32_at(head, 8)? as usize;
        let end = bin.checked_add(size)?;
        if &head[..4] != b"hbin" || size < 32 || end > len {
            return None;
        }
        let next = dirty.partition_point(|(_, dirty_end)| *dirty_end <= bin);
        if dirty.get(next).is_some_and(|(start, _)| *start < end) {
            apart.push((bin, end));
        }
        bin = end;
    }
    let apart = merged(apart);
    let held: usize = apart.iter().map(|(start, end)| end - start).sum();
    if held > len / 2 {
        return None;
    }
    Some(filled(base, &apart, writes))
}

/// Makes a log's writes to a hive's contents, which grow to take them.
fn write_pages(bins: &mut Vec<u8>, pages: &[(usize, &[u8])]) {
    for (offset, page) in pages {
        let end = offset + page.len();
        if end > bins.len() {
            bins.resize(end, 0);
        }
        bins[*offset..end].copy_from_slice(page);
    }
}

/// A hive held in memory, with its logs already replayed.
pub struct Hive {
    bins: Bins,
    root: u32,
    /// Hives from before Windows XP keep large values in one cell.
    splits_big_data: bool,
    pub replay: Replay,
    /// What the hive is called where damage in it is spoken of: the path
    /// of its file. Whoever loads it says.
    pub name: String,
}

struct Header {
    primary_sequence: u32,
    secondary_sequence: u32,
    minor_version: u32,
    file_type: u32,
    root: u32,
    bins_size: u32,
    checksum_ok: bool,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn header(block: &[u8]) -> Result<Header, HiveError> {
    if block.len() < SECTOR {
        return Err(HiveError::NotAHive("it is too short"));
    }
    if &block[..4] != b"regf" {
        return Err(HiveError::NotAHive("it does not start with \"regf\""));
    }
    // The checksum is every 32-bit word before it, folded together.
    let mut sum = 0u32;
    for word in block[..508].chunks_exact(4) {
        sum ^= u32::from_le_bytes(word.try_into().unwrap());
    }
    let sum = match sum {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        other => other,
    };
    let read = |at| u32_at(block, at).unwrap();
    Ok(Header {
        primary_sequence: read(4),
        secondary_sequence: read(8),
        minor_version: read(24),
        file_type: read(28),
        root: read(36),
        bins_size: read(40),
        checksum_ok: read(508) == sum,
    })
}

/// Marvin32, the hash Windows guards each log entry with, as the 64-bit
/// value the log stores.
fn marvin(data: &[u8], seed: u64) -> u64 {
    fn mix(lo: &mut u32, hi: &mut u32) {
        *hi ^= *lo;
        *lo = lo.rotate_left(20).wrapping_add(*hi);
        *hi = hi.rotate_left(9) ^ *lo;
        *lo = lo.rotate_left(27).wrapping_add(*hi);
        *hi = hi.rotate_left(19);
    }
    let (mut lo, mut hi) = (seed as u32, (seed >> 32) as u32);
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        lo = lo.wrapping_add(u32::from_le_bytes(chunk.try_into().unwrap()));
        mix(&mut lo, &mut hi);
    }
    // The bytes left over, then a marker bit above them.
    let rest = chunks.remainder();
    let mut last = 0x80u32 << (8 * rest.len());
    for (index, byte) in rest.iter().enumerate() {
        last |= (*byte as u32) << (8 * index);
    }
    lo = lo.wrapping_add(last);
    mix(&mut lo, &mut hi);
    mix(&mut lo, &mut hi);
    ((hi as u64) << 32) | lo as u64
}

/// One set of changes in a log.
struct LogEntry<'a> {
    sequence: u32,
    bins_size: u32,
    /// Where each changed stretch goes in the hive's contents, and its bytes.
    pages: Vec<(usize, &'a [u8])>,
}

/// The run of sound entries a log starts with, each one numbered one more
/// than the last. A log is reused from its start, so what follows the run
/// is left over from an earlier pass and is not part of it.
fn log_entries(log: &[u8]) -> Vec<LogEntry<'_>> {
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut at = SECTOR;
    while let Some(entry) = log_entry(log, at) {
        if entries
            .last()
            .is_some_and(|previous| entry.0.sequence != previous.sequence.wrapping_add(1))
        {
            break;
        }
        at += entry.1;
        entries.push(entry.0);
    }
    entries
}

/// The entry at `at`, and its size, if there is a sound one there.
fn log_entry(log: &[u8], at: usize) -> Option<(LogEntry<'_>, usize)> {
    let head = log.get(at..at.checked_add(40)?)?;
    if &head[..4] != b"HvLE" {
        return None;
    }
    let size = u32_at(head, 4)? as usize;
    if size < 40 || size & (SECTOR - 1) != 0 {
        return None;
    }
    let whole = log.get(at..at.checked_add(size)?)?;
    // One hash covers the changes, the other the entry's own header.
    if u64_at(head, 24)? != marvin(&whole[40..], LOG_HASH_SEED)
        || u64_at(head, 32)? != marvin(&head[..32], LOG_HASH_SEED)
    {
        return None;
    }
    let count = u32_at(head, 20)? as usize;
    let mut data = 40usize.checked_add(count.checked_mul(8)?)?;
    let mut pages = Vec::with_capacity(count.min(4096));
    for index in 0..count {
        let offset = u32_at(whole, 40 + index * 8)? as usize;
        let length = u32_at(whole, 44 + index * 8)? as usize;
        pages.push((offset, whole.get(data..data.checked_add(length)?)?));
        data += length;
    }
    Some((
        LogEntry {
            sequence: u32_at(head, 12)?,
            bins_size: u32_at(head, 16)?,
            pages,
        },
        size,
    ))
}

impl Hive {
    /// Reads a hive from the bytes of its file, replaying the transaction
    /// logs given with it. Each log is its file name and its bytes; a hive
    /// with no logs to hand is read as it stands.
    pub fn load(primary: Vec<u8>, logs: &[(String, Vec<u8>)]) -> Result<Hive, HiveError> {
        let logs: Vec<(&str, &[u8])> = logs
            .iter()
            .map(|(name, log)| (name.as_str(), log.as_slice()))
            .collect();
        Hive::load_from(Ok(primary), &logs)
    }

    /// The same, from bytes someone else holds as well. They are copied
    /// only if a log changes them.
    pub fn load_shared(
        primary: std::sync::Arc<Vec<u8>>,
        logs: &[(String, Vec<u8>)],
    ) -> Result<Hive, HiveError> {
        let logs: Vec<(&str, &[u8])> = logs
            .iter()
            .map(|(name, log)| (name.as_str(), log.as_slice()))
            .collect();
        Hive::load_from(Err(primary), &logs)
    }

    /// Loads a hive from the sources of an artifact: `primary` with the
    /// logs beside it, each read where it is if it is already in memory.
    /// Neither the hive nor a log is copied to be read; only the bins a
    /// log changes are.
    pub(crate) fn load_source(
        primary: &crate::SourceFile,
        logs: &[&crate::SourceFile],
    ) -> Result<Result<Hive, HiveError>, crate::ParseError> {
        let mut held = Vec::new();
        for log in logs {
            let whole = log.whole().map_err(|e| crate::ParseError::Io {
                path: log.original_path.clone(),
                source: e,
            })?;
            held.push((log.original_path.as_str(), whole));
        }
        let logs: Vec<(&str, &[u8])> = held.iter().map(|(name, log)| (*name, &**log)).collect();
        Ok(match &primary.content {
            crate::Content::Bytes(shared) => Hive::load_from(Err(shared.clone()), &logs),
            crate::Content::File(_) => Hive::load_from(
                Ok(primary.read_whole().map_err(|e| crate::ParseError::Io {
                    path: primary.original_path.clone(),
                    source: e,
                })?),
                &logs,
            ),
        })
    }

    /// `primary` is the hive's file: `Ok` where it is the hive's to keep,
    /// `Err` where it is shared.
    fn load_from(
        primary: Result<Vec<u8>, std::sync::Arc<Vec<u8>>>,
        logs: &[(&str, &[u8])],
    ) -> Result<Hive, HiveError> {
        let file: &[u8] = match &primary {
            Ok(own) => own,
            Err(shared) => shared,
        };
        let head = header(file)?;
        if file.len() < BASE {
            return Err(HiveError::NotAHive("it is too short"));
        }
        if head.file_type != 0 {
            return Err(HiveError::NotAHive("it is a transaction log, not a hive"));
        }
        // How much the file holds after its header.
        let held = file.len() - BASE;
        // The contents where they can be written to: at once where the file
        // is the hive's own, and where it is shared only when a log first
        // writes to them.
        let mut writes: Vec<(usize, &[u8])> = Vec::new();
        let (mut changed, shared) = match primary {
            Ok(mut own) => {
                own.drain(..BASE);
                (Some(own), None)
            }
            Err(shared) => (None, Some(shared)),
        };
        let mut bins_size = head.bins_size as usize;
        let mut root = head.root;

        let mut replay = Replay {
            // Windows makes the two numbers differ while a write to the hive
            // is under way and equal again once it is done.
            needed: head.primary_sequence != head.secondary_sequence || !head.checksum_ok,
            ..Replay::default()
        };
        if replay.needed {
            // Each usable log, with the entries it starts with.
            let mut usable = Vec::new();
            for (name, log) in logs {
                match header(log) {
                    Err(_) => replay.notes.push(format!("{name} is empty or not a log")),
                    Ok(h) if !h.checksum_ok => replay
                        .notes
                        .push(format!("{name} has a damaged header and was not used")),
                    Ok(h) if h.file_type != 6 => replay.notes.push(format!(
                        "{name} is in the log format used before Windows 8.1, which is not replayed"
                    )),
                    Ok(h) => {
                        let entries = log_entries(log);
                        if !entries.is_empty() {
                            usable.push((name, entries, h.root));
                        }
                    }
                }
            }
            // Oldest changes first.
            usable.sort_by_key(|(_, entries, _)| entries[0].sequence);
            // A hive grows only by pages a log holds, so it is never
            // larger than itself and its logs together. An entry that
            // writes further out than that is damage, and is not followed
            // into gigabytes of nothing.
            let most = held + logs.iter().map(|(_, log)| log.len()).sum::<usize>();
            let mut next = None;
            for (name, entries, log_root) in usable {
                let mut applied: Option<AppliedLog> = None;
                for entry in &entries {
                    // Changes the hive already holds.
                    if next.is_none() && entry.sequence < head.secondary_sequence {
                        continue;
                    }
                    // A gap: the entries after it belong to an older pass.
                    if next.is_some_and(|expected| entry.sequence != expected) {
                        break;
                    }
                    if entry
                        .pages
                        .iter()
                        .any(|(offset, page)| offset.saturating_add(page.len()) > most)
                    {
                        replay.notes.push(format!(
                            "{name}: entry {} writes past where the hive could end; it and \
                             what follows it were not used",
                            entry.sequence
                        ));
                        break;
                    }
                    bins_size = entry.bins_size as usize;
                    match &mut changed {
                        Some(bins) => write_pages(bins, &entry.pages),
                        // A shared hive is written to once it is known
                        // which of its bins the writes touch.
                        None => writes.extend(entry.pages.iter().copied()),
                    }
                    next = Some(entry.sequence.wrapping_add(1));
                    let log = applied.get_or_insert(AppliedLog {
                        name: name.to_string(),
                        entries: 0,
                        first_sequence: entry.sequence,
                        last_sequence: entry.sequence,
                    });
                    log.entries += 1;
                    log.last_sequence = entry.sequence;
                }
                if let Some(log) = applied {
                    replay.applied.push(log);
                    if !head.checksum_ok {
                        root = log_root;
                    }
                }
            }
            if replay.applied.is_empty() {
                replay.notes.push(
                    "the hive was being written when it was collected and no usable transaction \
                     log was found, so recent changes may be missing"
                        .to_string(),
                );
            }
        }

        let written_to = writes
            .iter()
            .map(|(offset, page)| offset + page.len())
            .max()
            .unwrap_or(0);
        let length = changed.as_ref().map_or(held.max(written_to), Vec::len);
        if bins_size > length {
            // Bins the header counts but the file does not hold. What is
            // there is still read.
            replay.notes.push(format!(
                "the hive says it holds {bins_size} bytes but only {length} were collected"
            ));
        }
        let length = length.min(bins_size);
        let bins = match (changed, shared) {
            (Some(mut own), _) => {
                own.truncate(length);
                Bins::Owned(own)
            }
            (None, Some(file)) => match held_apart(&file, &writes, length) {
                Some(changed) => Bins::Shared {
                    file,
                    len: length,
                    changed,
                },
                None => {
                    let mut own = file[BASE..].to_vec();
                    write_pages(&mut own, &writes);
                    own.truncate(length);
                    Bins::Owned(own)
                }
            },
            (None, None) => Bins::Owned(Vec::new()),
        };
        Ok(Hive {
            bins,
            root,
            splits_big_data: head.minor_version > 3,
            replay,
            name: String::new(),
        })
    }

    /// How a hive loaded from shared bytes holds what its logs changed:
    /// how many stretches it holds apart and how many bytes they come to.
    /// `None` for a hive that has a copy of its own of all of it.
    pub fn held_apart(&self) -> Option<(usize, usize)> {
        match &self.bins {
            Bins::Owned(_) => None,
            Bins::Shared { changed, .. } => Some((
                changed.len(),
                changed.iter().map(|(_, bytes)| bytes.len()).sum(),
            )),
        }
    }

    /// The contents of the cell at `offset`, without its size.
    fn cell(&self, offset: u32) -> Result<&[u8], HiveError> {
        let at = offset as usize;
        let size = self
            .bins
            .u32_at(at)
            .ok_or_else(|| damaged(format!("a cell at {offset:#x} is outside the hive")))?
            as i32;
        // A cell in use has its size stored negated.
        let size = size.unsigned_abs() as usize;
        if size < 4 {
            return Err(damaged(format!("the cell at {offset:#x} has no size")));
        }
        self.bins
            .get(at + 4..at + size)
            .ok_or_else(|| damaged(format!("the cell at {offset:#x} runs past the hive")))
    }

    fn key(&self, offset: u32) -> Result<Key<'_>, HiveError> {
        let cell = self.cell(offset)?;
        if cell.len() < 76 || &cell[..2] != b"nk" {
            return Err(damaged(format!("the cell at {offset:#x} is not a key")));
        }
        Ok(Key {
            hive: self,
            cell,
            at: offset,
        })
    }

    pub fn root(&self) -> Result<Key<'_>, HiveError> {
        self.key(self.root)
    }

    /// The key at `path`, its parts separated by backslashes, from the root.
    /// Names are matched without regard to case, as the registry does.
    pub fn open(&self, path: &str) -> Result<Option<Key<'_>>, HiveError> {
        let mut key = self.root()?;
        for part in path.split('\\').filter(|part| !part.is_empty()) {
            match key.subkey(part)? {
                Some(found) => key = found,
                None => return Ok(None),
            }
        }
        Ok(Some(key))
    }
}

/// A key found in space the hive no longer uses.
pub struct DeletedKey<'h> {
    pub key: Key<'h>,
    /// The path of the key it was under, where that can still be followed
    /// back to the root. The keys on the way may be deleted ones too.
    pub parent: Option<String>,
}

impl Hive {
    /// Keys that have been deleted but not yet written over.
    ///
    /// Deleting a key marks its cells as free and leaves their contents
    /// until something else needs the space. This looks through the free
    /// space for whatever still has the shape of a key. What such a key
    /// points to (its values, their data, its subkeys) is free space as
    /// well and may have been reused, so anything read through a deleted
    /// key can be partly or wholly something else: read it with
    /// `values_readable`, and treat what comes back as a lead.
    pub fn deleted_keys(&self) -> Vec<DeletedKey<'_>> {
        let mut found = Vec::new();
        let mut bin = 0usize;
        while self.bins.get(bin..bin + 4) == Some(b"hbin".as_slice()) {
            let size = self.bins.u32_at(bin + 8).unwrap_or(0) as usize;
            let Some(end) = bin
                .checked_add(size)
                .filter(|end| size >= 32 && *end <= self.bins.len())
            else {
                break;
            };
            let mut cell = bin + 32;
            while let Some(stored) = self.bins.u32_at(cell) {
                let length = (stored as i32).unsigned_abs() as usize;
                if length < 8 || cell + length > end {
                    break;
                }
                // A free cell has its size stored as it is, not negated.
                if (stored as i32) > 0 {
                    self.keys_in_free_space(cell, cell + length, &mut found);
                }
                cell += length;
            }
            bin = end;
        }
        found
    }

    /// Free cells are merged with their neighbours, so one stretch of free
    /// space can hold several former cells. Each began on an 8-byte boundary.
    fn keys_in_free_space<'h>(&'h self, from: usize, to: usize, found: &mut Vec<DeletedKey<'h>>) {
        let mut at = from;
        while at + 4 + 76 < to {
            if self.bins.get(at + 4..at + 6) == Some(b"nk".as_slice()) {
                // The size the cell had, where it is still there to read.
                let own = (self.bins.u32_at(at).unwrap_or(0) as i32).unsigned_abs() as usize;
                let limit = if own >= 80 && at + own <= to {
                    at + own
                } else {
                    to
                };
                let key = self.bins.get(at + 4..limit).map(|cell| Key {
                    hive: self,
                    cell,
                    at: at as u32,
                });
                if let Some(key) = key.filter(Key::is_plausible) {
                    let parent = self.path_of(u32_at(key.cell, 16).unwrap_or(u32::MAX));
                    found.push(DeletedKey { key, parent });
                }
            }
            at += 8;
        }
    }

    /// The path from the root of the key at `offset`, or `None` if there is
    /// no key there or it does not lead back to the root. A key on the way
    /// that has been deleted is followed while it still looks like a key.
    fn path_of(&self, mut offset: u32) -> Option<String> {
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        while offset != self.root {
            let in_use = (self.bins.u32_at(offset as usize)? as i32) < 0;
            if !seen.insert(offset) || names.len() > 512 {
                return None;
            }
            let key = self.key(offset).ok()?;
            if !in_use && !key.is_plausible() {
                return None;
            }
            names.push(key.name());
            offset = u32_at(key.cell, 16)?;
        }
        names.reverse();
        Some(names.join("\\"))
    }
}

/// Text stored as one byte per character or as UTF-16.
fn text(bytes: &[u8], one_byte: bool) -> String {
    if one_byte {
        // Windows stores a name this way only when every character of it
        // is below U+0100, and stores the low byte of each: so a byte is
        // its own code point, whatever code page the machine uses. A
        // name with a character outside that range (a curly quote, the
        // euro sign) is stored as UTF-16.
        bytes.iter().map(|&b| b as char).collect()
    } else {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    }
}

/// A Windows timestamp (100 ns ticks since 1601) as UTC epoch milliseconds.
pub fn filetime_ms(ticks: u64) -> i64 {
    (ticks / 10_000) as i64 - 11_644_473_600_000
}

/// The same, where zero may stand for "no time": Windows writes zero where
/// it records none, and that is not midnight on the first day of 1601.
pub fn filetime(ticks: u64) -> Option<i64> {
    (ticks != 0).then(|| filetime_ms(ticks))
}

#[derive(Clone, Copy)]
pub struct Key<'h> {
    hive: &'h Hive,
    cell: &'h [u8],
    /// Where the key's cell is in the hive.
    at: u32,
}

/// Deleted keys, by where the key each was under is in the hive.
pub type Orphans<'h> = HashMap<u32, Vec<Key<'h>>>;

impl Hive {
    /// The deleted keys still in the hive, by the key each was under.
    ///
    /// When a key is deleted with what is under it, its list of subkeys
    /// goes too, but each key under it still says which key it was under.
    /// This lets them be found again from that key, as `Key::child` does.
    pub fn orphans(&self) -> Orphans<'_> {
        let mut by_parent: Orphans<'_> = HashMap::new();
        for deleted in self.deleted_keys() {
            if let Some(parent) = u32_at(deleted.key.cell, 16) {
                by_parent.entry(parent).or_default().push(deleted.key);
            }
        }
        by_parent
    }
}

impl<'h> Key<'h> {
    /// Where the key is in the hive, as the keys under it refer to it.
    pub(crate) fn offset(&self) -> u32 {
        self.at
    }

    /// The key named `name` under this one: by this key's own list of
    /// subkeys, and where it has none to follow (a deleted key's list is
    /// usually gone), among the deleted keys that say they were under it.
    pub(crate) fn child(&self, name: &str, orphans: &Orphans<'h>) -> Option<Key<'h>> {
        self.subkey(name).ok().flatten().or_else(|| {
            orphans
                .get(&self.offset())?
                .iter()
                .find(|key| key.name().eq_ignore_ascii_case(name))
                .copied()
        })
    }

    pub fn name(&self) -> String {
        let length = u16_at(self.cell, 72).unwrap_or(0) as usize;
        let one_byte = u16_at(self.cell, 2).unwrap_or(0) & 0x20 != 0;
        text(
            self.cell.get(76..76 + length).unwrap_or(&self.cell[76..]),
            one_byte,
        )
    }

    /// Whether this still looks like a key: for telling what is left of a
    /// deleted key from other bytes that happen to begin the same way.
    fn is_plausible(&self) -> bool {
        let length = u16_at(self.cell, 72).unwrap_or(0) as usize;
        let name = self.name();
        // Between 1990 and 2100.
        let written = (122_000_000_000_000_000..157_800_000_000_000_000)
            .contains(&u64_at(self.cell, 4).unwrap_or(0));
        length > 0
            && length <= 512
            && 76 + length <= self.cell.len()
            && written
            && !name.is_empty()
            && !name
                .chars()
                .any(|c| c.is_control() || c == '\\' || c == '\u{fffd}')
    }

    /// The values that can still be read, leaving out any that cannot. For
    /// a deleted key, whose values may have been written over.
    pub fn values_readable(&self) -> Vec<Value> {
        let count = (u32_at(self.cell, 36).unwrap_or(0) as usize).min(4096);
        let Ok(list) = self.hive.cell(u32_at(self.cell, 40).unwrap_or(u32::MAX)) else {
            return Vec::new();
        };
        (0..count)
            .filter_map(|index| self.value(u32_at(list, index * 4)?).ok())
            .collect()
    }

    /// The values of a deleted key that are still its own.
    ///
    /// Deleting a key frees its list of values, each value's record and
    /// each value's data. A cell among them that is in use again has been
    /// given to something else, so a value is given only when its record
    /// and its data are both still unused space, and it still reads as a
    /// value. Unused space can have been used and freed again in between,
    /// so what is given is still a lead to corroborate.
    pub fn values_left(&self) -> Vec<Value> {
        let free = |offset: u32| {
            self.hive
                .bins
                .u32_at(offset as usize)
                .is_some_and(|size| (size as i32) > 0)
        };
        let count = (u32_at(self.cell, 36).unwrap_or(0) as usize).min(4096);
        let at = u32_at(self.cell, 40).unwrap_or(u32::MAX);
        let Ok(list) = self.hive.cell(at) else {
            return Vec::new();
        };
        if !free(at) {
            return Vec::new();
        }
        (0..count)
            .filter_map(|index| {
                let offset = u32_at(list, index * 4)?;
                if !free(offset) {
                    return None;
                }
                let record = self.hive.cell(offset).ok()?;
                let stored = u32_at(record, 4)?;
                let apart = stored & 0x8000_0000 == 0 && stored != 0;
                if apart && !free(u32_at(record, 8)?) {
                    return None;
                }
                let value = self.value(offset).ok()?;
                let named = value.name.len() <= 512
                    && !value
                        .name
                        .chars()
                        .any(|c| c.is_control() || c == '\u{fffd}');
                let typed = value.kind <= 11 || value.kind >> 12 == 0x5f5e;
                (named && typed).then_some(value)
            })
            .collect()
    }

    /// Values taken off this key whose records are still in the hive.
    ///
    /// Removing a value lowers the key's count and frees the value's cell;
    /// the key's list of values keeps its size, so a slot past the count can
    /// still point at the record that was removed. A value is reported from
    /// such a slot only when its cell is free and still reads as a value.
    /// The data it points to is free space as well and may have been reused.
    pub fn values_removed(&self) -> Vec<Value> {
        let count = (u32_at(self.cell, 36).unwrap_or(0) as usize).min(4096);
        let Ok(list) = self.hive.cell(u32_at(self.cell, 40).unwrap_or(u32::MAX)) else {
            return Vec::new();
        };
        let kept: Vec<u32> = (0..count).filter_map(|i| u32_at(list, i * 4)).collect();
        let mut seen = Vec::new();
        (count..(list.len() / 4).min(4096))
            .filter_map(|index| {
                let offset = u32_at(list, index * 4)?;
                if kept.contains(&offset) || seen.contains(&offset) {
                    return None;
                }
                seen.push(offset);
                // A free cell has its size stored as it is, not negated.
                let free = (self.hive.bins.u32_at(offset as usize)? as i32) > 0;
                let value = self.value(offset).ok()?;
                let named = !value.name.is_empty()
                    && value.name.len() <= 512
                    && !value
                        .name
                        .chars()
                        .any(|c| c.is_control() || c == '\u{fffd}');
                // An ordinary type, or one of those a packaged app's
                // settings carry (see `software_keys`).
                let typed = value.kind <= 11 || value.kind >> 12 == 0x5f5e;
                (free && named && typed).then_some(value)
            })
            .collect()
    }

    /// When the key was last written, UTC epoch milliseconds. A stored
    /// time of zero is no time, and nothing is given for it.
    pub fn last_write(&self) -> Option<i64> {
        u64_at(self.cell, 4).and_then(filetime)
    }

    pub fn subkey_count(&self) -> u32 {
        u32_at(self.cell, 20).unwrap_or(0)
    }

    /// The key's subkeys: those that can be read. One that cannot, or a
    /// part of the list that cannot, costs only itself; what was lost is
    /// said in the parse's notes (see `notes`), so the artifact reports
    /// it. Only lists that could not be those of a hive at all are an
    /// error.
    pub fn subkeys(&self) -> Result<Vec<Key<'h>>, HiveError> {
        let (keys, lost) = self.subkeys_and_damage()?;
        if !lost.is_empty() {
            let place = match (self.hive.name.as_str(), self.path()) {
                ("", path) => path,
                (name, path) => format!("{name}: {path}"),
            };
            for problem in lost {
                crate::notes::add(format!(
                    "{place}: not every subkey could be read ({problem}); the others are given"
                ));
            }
        }
        Ok(keys)
    }

    /// The key's subkeys that can be read, and what stopped the reading of
    /// any that cannot: for a caller that reports the damage itself.
    pub fn subkeys_and_damage(&self) -> Result<(Vec<Key<'h>>, Vec<HiveError>), HiveError> {
        let count = self.subkey_count();
        let (mut offsets, mut lost) = (Vec::new(), Vec::new());
        if count > 0 {
            let list = u32_at(self.cell, 28).unwrap_or(u32::MAX);
            self.list(list, 0, &mut offsets, &mut lost)?;
        }
        // A key is listed once; a hive that says otherwise is looping.
        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        for offset in offsets {
            if seen.insert(offset) {
                match self.hive.key(offset) {
                    Ok(key) => keys.push(key),
                    Err(e) => lost.push(e),
                }
            }
        }
        Ok((keys, lost))
    }

    /// The key's path from the root, or where that cannot be followed, its
    /// name.
    fn path(&self) -> String {
        self.hive
            .path_of(self.at)
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| self.name())
    }

    /// Gathers the key offsets in a subkey list, following lists of lists.
    /// A list that cannot be read is put in `lost` and the rest gone on
    /// with; an error is returned only for lists no hive could hold.
    fn list(
        &self,
        offset: u32,
        depth: u32,
        out: &mut Vec<u32>,
        lost: &mut Vec<HiveError>,
    ) -> Result<(), HiveError> {
        if depth > MAX_LIST_DEPTH {
            return Err(damaged("subkey lists are nested too deeply"));
        }
        let cell = match self.hive.cell(offset) {
            Ok(cell) => cell,
            Err(e) => {
                lost.push(e);
                return Ok(());
            }
        };
        let Some(count) = u16_at(cell, 2) else {
            lost.push(damaged("a subkey list is cut short"));
            return Ok(());
        };
        let (step, nested) = match cell.get(..2) {
            // Offset and a hash or name hint for each key.
            Some(b"lf") | Some(b"lh") => (8, false),
            Some(b"li") => (4, false),
            Some(b"ri") => (4, true),
            _ => {
                lost.push(damaged(format!(
                    "the cell at {offset:#x} is not a subkey list"
                )));
                return Ok(());
            }
        };
        for index in 0..count as usize {
            // What the list names before it is cut short is still named.
            let Some(item) = u32_at(cell, 4 + index * step) else {
                lost.push(damaged("a subkey list is cut short"));
                break;
            };
            if nested {
                self.list(item, depth + 1, out, lost)?;
            } else {
                out.push(item);
            }
            // Every key takes room in the hive, so a list cannot name more
            // keys than the hive has room for. Lists that point at one
            // another can otherwise name the same few a great many times.
            if out.len() > self.hive.bins.len() / 8 {
                return Err(damaged(
                    "a subkey list names more keys than the hive can hold",
                ));
            }
        }
        Ok(())
    }

    pub fn subkey(&self, name: &str) -> Result<Option<Key<'h>>, HiveError> {
        Ok(self
            .subkeys()?
            .into_iter()
            .find(|key| key.name().eq_ignore_ascii_case(name)))
    }

    pub fn values(&self) -> Result<Vec<Value>, HiveError> {
        let count = u32_at(self.cell, 36).unwrap_or(0) as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let list = self.hive.cell(u32_at(self.cell, 40).unwrap_or(u32::MAX))?;
        let mut values = Vec::with_capacity(count.min(4096));
        for index in 0..count {
            let offset =
                u32_at(list, index * 4).ok_or_else(|| damaged("a value list is cut short"))?;
            values.push(self.value(offset)?);
        }
        Ok(values)
    }

    fn value(&self, offset: u32) -> Result<Value, HiveError> {
        let cell = self.hive.cell(offset)?;
        if cell.len() < 20 || &cell[..2] != b"vk" {
            return Err(damaged(format!("the cell at {offset:#x} is not a value")));
        }
        let name_length = u16_at(cell, 2).unwrap() as usize;
        let one_byte = u16_at(cell, 16).unwrap() & 1 != 0;
        let name = text(
            cell.get(20..20 + name_length)
                .ok_or_else(|| damaged("a value's name is cut short"))?,
            one_byte,
        );
        let stored = u32_at(cell, 4).unwrap();
        let length = (stored & 0x7FFF_FFFF) as usize;
        let (data, slack) = if stored & 0x8000_0000 != 0 {
            // Up to four bytes are kept in place of the offset.
            (cell[8..12][..length.min(4)].to_vec(), Vec::new())
        } else if length == 0 {
            (Vec::new(), Vec::new())
        } else {
            self.data(u32_at(cell, 8).unwrap(), length)?
        };
        Ok(Value {
            name,
            kind: u32_at(cell, 12).unwrap(),
            data,
            slack,
        })
    }

    /// A value's data, and the slack after it: what is left in the cells
    /// that hold the data once the data itself is taken out.
    fn data(&self, offset: u32, length: usize) -> Result<(Vec<u8>, Vec<u8>), HiveError> {
        let cell = self.hive.cell(offset)?;
        if !(self.hive.splits_big_data && length > BIG_DATA_SEGMENT) {
            if cell.len() < length {
                return Err(damaged("a value's data is cut short"));
            }
            return Ok((cell[..length].to_vec(), cell[length..].to_vec()));
        }
        // Large data: a list of segments, each holding the next stretch.
        if cell.get(..2) != Some(b"db".as_slice()) {
            return Err(damaged("a large value is not stored as segments"));
        }
        let segments = u16_at(cell, 2).unwrap_or(0) as usize;
        let list = self.hive.cell(u32_at(cell, 4).unwrap_or(u32::MAX))?;
        let mut data = Vec::with_capacity(length);
        let mut slack = Vec::new();
        for index in 0..segments {
            let segment = self.hive.cell(
                u32_at(list, index * 4).ok_or_else(|| damaged("a segment list is cut short"))?,
            )?;
            // A segment cell is a little larger than the data it carries.
            let held = &segment[..segment.len().min(BIG_DATA_SEGMENT)];
            let take = (length - data.len()).min(BIG_DATA_SEGMENT);
            data.extend_from_slice(
                held.get(..take)
                    .ok_or_else(|| damaged("a large value's segment is cut short"))?,
            );
            // Whatever the last segment holds past the end of the data, and
            // any segment after it, is left over from a longer value.
            slack.extend_from_slice(&held[take..]);
        }
        if data.len() != length {
            return Err(damaged("a large value is missing segments"));
        }
        Ok((data, slack))
    }
}

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Empty for a key's default value.
    pub name: String,
    /// The registry type, `REG_SZ` and so on.
    pub kind: u32,
    pub data: Vec<u8>,
    /// What follows the data in the cells that hold it: unused space, which
    /// can still hold the end of an earlier, longer value. Empty for data
    /// kept inside the value's own record.
    pub slack: Vec<u8>,
}

impl Value {
    /// The text of a string value, without its terminator.
    pub fn string(&self) -> Option<String> {
        if !matches!(self.kind, REG_SZ | REG_EXPAND_SZ) {
            return None;
        }
        let whole = text(&self.data, false);
        Some(match whole.find('\0') {
            Some(end) => whole[..end].to_string(),
            None => whole,
        })
    }

    /// The number in a 32-bit or 64-bit value.
    pub fn number(&self) -> Option<u64> {
        match self.kind {
            REG_DWORD => u32_at(&self.data, 0).map(u64::from),
            REG_QWORD => u64_at(&self.data, 0),
            _ => None,
        }
    }
}

/// Builds small hives and logs for tests, here and in the parsers that read
/// hives. What it writes follows the layout above, nothing more.
#[cfg(test)]
pub mod build {
    use super::*;

    pub struct Builder {
        pub bins: Vec<u8>,
    }

    pub enum Data<'a> {
        Text(&'a str),
        Dword(u32),
        Qword(u64),
        Raw(u32, Vec<u8>),
    }

    impl Default for Builder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Builder {
        pub fn new() -> Self {
            let mut bins = vec![0u8; 32];
            bins[..4].copy_from_slice(b"hbin");
            Builder { bins }
        }

        /// Adds a cell and returns its offset.
        pub fn cell(&mut self, content: &[u8]) -> u32 {
            let offset = self.bins.len();
            let size = (content.len() + 4).div_ceil(8) * 8;
            self.bins.extend_from_slice(&(-(size as i32)).to_le_bytes());
            self.bins.extend_from_slice(content);
            self.bins.resize(offset + size, 0);
            offset as u32
        }

        pub fn value(&mut self, name: &str, data: Data) -> u32 {
            let (kind, bytes) = match data {
                Data::Text(text) => (
                    REG_SZ,
                    text.encode_utf16()
                        .chain([0])
                        .flat_map(u16::to_le_bytes)
                        .collect(),
                ),
                Data::Dword(n) => (REG_DWORD, n.to_le_bytes().to_vec()),
                Data::Qword(n) => (REG_QWORD, n.to_le_bytes().to_vec()),
                Data::Raw(kind, bytes) => (kind, bytes),
            };
            let mut cell = b"vk".to_vec();
            cell.extend_from_slice(&(name.len() as u16).to_le_bytes());
            if bytes.len() <= 4 {
                cell.extend_from_slice(&(bytes.len() as u32 | 0x8000_0000).to_le_bytes());
                let mut inline = bytes.clone();
                inline.resize(4, 0);
                cell.extend_from_slice(&inline);
            } else {
                let at = if bytes.len() > BIG_DATA_SEGMENT {
                    let segments: Vec<u32> = bytes
                        .chunks(BIG_DATA_SEGMENT)
                        .map(|chunk| self.cell(chunk))
                        .collect();
                    let list: Vec<u8> = segments.iter().flat_map(|s| s.to_le_bytes()).collect();
                    let list = self.cell(&list);
                    let mut db = b"db".to_vec();
                    db.extend_from_slice(&(segments.len() as u16).to_le_bytes());
                    db.extend_from_slice(&list.to_le_bytes());
                    self.cell(&db)
                } else {
                    self.cell(&bytes)
                };
                cell.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                cell.extend_from_slice(&at.to_le_bytes());
            }
            cell.extend_from_slice(&kind.to_le_bytes());
            cell.extend_from_slice(&1u16.to_le_bytes()); // one-byte name
            cell.extend_from_slice(&[0, 0]);
            cell.extend_from_slice(name.as_bytes());
            self.cell(&cell)
        }

        /// Records `parent` as the key that `child` is under, as Windows
        /// does in every key.
        pub fn adopt(&mut self, child: u32, parent: u32) {
            let at = child as usize + 4 + 16;
            self.bins[at..at + 4].copy_from_slice(&parent.to_le_bytes());
        }

        /// Marks a cell as free, which is all that deleting does to it.
        pub fn free(&mut self, offset: u32) {
            let at = offset as usize;
            let size = i32::from_le_bytes(self.bins[at..at + 4].try_into().unwrap());
            self.bins[at..at + 4].copy_from_slice(&size.abs().to_le_bytes());
        }

        /// Deletes a key as Windows does: its cell, its list of values,
        /// each value and each value's data are freed, and their
        /// contents left.
        pub fn free_key(&mut self, key: u32) {
            let word =
                |bins: &[u8], at: usize| u32::from_le_bytes(bins[at..at + 4].try_into().unwrap());
            let count = word(&self.bins, key as usize + 4 + 36);
            let list = word(&self.bins, key as usize + 4 + 40);
            if count > 0 && list != u32::MAX {
                for index in 0..count as usize {
                    let value = word(&self.bins, list as usize + 4 + index * 4);
                    let stored = word(&self.bins, value as usize + 4 + 4);
                    if stored & 0x8000_0000 == 0 && stored != 0 {
                        self.free(word(&self.bins, value as usize + 4 + 8));
                    }
                    self.free(value);
                }
                self.free(list);
            }
            self.free(key);
        }

        /// Marks a freed cell as in use again, as when Windows gives its
        /// room to something else.
        pub fn reuse(&mut self, offset: u32) {
            let at = offset as usize;
            let size = i32::from_le_bytes(self.bins[at..at + 4].try_into().unwrap());
            self.bins[at..at + 4].copy_from_slice(&(-size.abs()).to_le_bytes());
        }

        /// Takes the last value off a key as Windows does: the count goes
        /// down by one and the value's cell is freed, and the key's list of
        /// values is left as it was.
        pub fn remove_last_value(&mut self, key: u32, value: u32) {
            let at = key as usize + 4 + 36;
            let count = u32::from_le_bytes(self.bins[at..at + 4].try_into().unwrap());
            self.bins[at..at + 4].copy_from_slice(&(count - 1).to_le_bytes());
            self.free(value);
        }

        /// Adds a key holding the given values and subkeys.
        pub fn key(&mut self, name: &str, written: u64, values: &[u32], subkeys: &[u32]) -> u32 {
            let value_list = if values.is_empty() {
                u32::MAX
            } else {
                let list: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
                self.cell(&list)
            };
            let subkey_list = if subkeys.is_empty() {
                u32::MAX
            } else {
                let mut list = b"lh".to_vec();
                list.extend_from_slice(&(subkeys.len() as u16).to_le_bytes());
                for key in subkeys {
                    list.extend_from_slice(&key.to_le_bytes());
                    list.extend_from_slice(&[0; 4]);
                }
                self.cell(&list)
            };
            let mut cell = vec![0u8; 76];
            cell[..2].copy_from_slice(b"nk");
            cell[2..4].copy_from_slice(&0x20u16.to_le_bytes()); // one-byte name
            cell[4..12].copy_from_slice(&written.to_le_bytes());
            cell[20..24].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
            cell[28..32].copy_from_slice(&subkey_list.to_le_bytes());
            cell[36..40].copy_from_slice(&(values.len() as u32).to_le_bytes());
            cell[40..44].copy_from_slice(&value_list.to_le_bytes());
            cell[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            cell.extend_from_slice(name.as_bytes());
            self.cell(&cell)
        }

        /// The finished hive file, with `root` as its root key. A hive whose
        /// two sequence numbers differ is one caught part-way through a write.
        pub fn finish(mut self, root: u32, primary: u32, secondary: u32) -> Vec<u8> {
            let size = self.bins.len().div_ceil(PAGE) * PAGE;
            self.bins.resize(size, 0);
            self.bins[8..12].copy_from_slice(&(size as u32).to_le_bytes());
            let mut file = base_block(0, primary, secondary, root, size as u32);
            file.extend_from_slice(&self.bins);
            file
        }
    }

    pub fn base_block(kind: u32, primary: u32, secondary: u32, root: u32, bins: u32) -> Vec<u8> {
        let mut block = vec![0u8; if kind == 0 { BASE } else { SECTOR }];
        block[..4].copy_from_slice(b"regf");
        block[4..8].copy_from_slice(&primary.to_le_bytes());
        block[8..12].copy_from_slice(&secondary.to_le_bytes());
        block[20..24].copy_from_slice(&1u32.to_le_bytes());
        block[24..28].copy_from_slice(&5u32.to_le_bytes());
        block[28..32].copy_from_slice(&kind.to_le_bytes());
        block[36..40].copy_from_slice(&root.to_le_bytes());
        block[40..44].copy_from_slice(&bins.to_le_bytes());
        let mut sum = 0u32;
        for word in block[..508].chunks_exact(4) {
            sum ^= u32::from_le_bytes(word.try_into().unwrap());
        }
        block[508..512].copy_from_slice(&sum.to_le_bytes());
        block
    }

    /// A log holding one entry per set of pages given, numbered from `first`.
    pub fn log(first: u32, bins: u32, entries: &[Vec<(u32, Vec<u8>)>]) -> Vec<u8> {
        let mut log = base_block(6, first, first, 0, bins);
        for (index, pages) in entries.iter().enumerate() {
            let mut body = Vec::new();
            for (offset, page) in pages {
                body.extend_from_slice(&offset.to_le_bytes());
                body.extend_from_slice(&(page.len() as u32).to_le_bytes());
            }
            for (_, page) in pages {
                body.extend_from_slice(page);
            }
            let size = (40 + body.len()).div_ceil(SECTOR) * SECTOR;
            body.resize(size - 40, 0);
            let mut head = b"HvLE".to_vec();
            head.extend_from_slice(&(size as u32).to_le_bytes());
            head.extend_from_slice(&0u32.to_le_bytes());
            head.extend_from_slice(&(first + index as u32).to_le_bytes());
            head.extend_from_slice(&bins.to_le_bytes());
            head.extend_from_slice(&(pages.len() as u32).to_le_bytes());
            head.extend_from_slice(&marvin(&body, LOG_HASH_SEED).to_le_bytes());
            let second = marvin(&head, LOG_HASH_SEED);
            head.extend_from_slice(&second.to_le_bytes());
            log.extend_from_slice(&head);
            log.extend_from_slice(&body);
        }
        log
    }
}

#[cfg(test)]
mod tests {
    use super::build::{Builder, Data};
    use super::*;

    #[test]
    fn a_one_byte_name_is_read_a_byte_to_a_code_point() {
        // What Windows stores is the low byte of each character, so 0x93
        // is U+0093 and not the curly quote a code page would make of it.
        assert_eq!(text(&[b'a', 0xE9, 0x93], true), "a\u{e9}\u{93}");
        assert_eq!(text(&[0x1C, 0x20, 0xAC, 0x20], false), "\u{201c}\u{20ac}");
    }

    #[test]
    fn a_subkey_that_cannot_be_read_costs_only_itself() {
        let mut b = Builder::new();
        let one = b.key("One", WRITTEN, &[], &[]);
        let two = b.key("Two", WRITTEN, &[], &[]);
        let three = b.key("Three", WRITTEN, &[], &[]);
        let parent = b.key("Parent", WRITTEN, &[], &[one, two, three]);
        let root = b.key("ROOT", WRITTEN, &[], &[parent]);
        b.adopt(parent, root);
        // The second is no longer a key.
        let at = two as usize + 4;
        b.bins[at..at + 2].copy_from_slice(b"xx");
        let mut hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();
        hive.name = r"C:\Windows\System32\config\SOFTWARE".to_string();
        let parent = hive.open("Parent").unwrap().unwrap();

        let (keys, lost) = parent.subkeys_and_damage().unwrap();
        let names: Vec<String> = keys.iter().map(Key::name).collect();
        assert_eq!(names, ["One", "Three"]);
        assert_eq!(lost.len(), 1);

        // Asked for the plain way, the others are given and the loss said.
        let (keys, said) = crate::notes::taking(|| parent.subkeys().unwrap());
        assert_eq!(keys.len(), 2);
        assert_eq!(said.len(), 1);
        assert!(said[0].starts_with(r"C:\Windows\System32\config\SOFTWARE: Parent: "));
        assert!(said[0].contains("is not a key"), "{}", said[0]);
        assert!(parent.subkey("Three").unwrap().is_some());
    }

    #[test]
    fn a_list_of_lists_with_one_bad_list_gives_the_rest() {
        let mut b = Builder::new();
        let one = b.key("One", WRITTEN, &[], &[]);
        let two = b.key("Two", WRITTEN, &[], &[]);
        let parent = b.key("Parent", WRITTEN, &[], &[one]);
        let list_of = |b: &mut Builder, kind: &[u8; 2], items: &[u32]| {
            let mut cell = kind.to_vec();
            cell.extend_from_slice(&(items.len() as u16).to_le_bytes());
            for item in items {
                cell.extend_from_slice(&item.to_le_bytes());
            }
            b.cell(&cell)
        };
        let good = list_of(&mut b, b"li", &[one]);
        let bad = list_of(&mut b, b"zz", &[two]);
        let more = list_of(&mut b, b"li", &[two]);
        let lists = list_of(&mut b, b"ri", &[good, bad, 0x7fff_fff0, more]);
        let at = parent as usize + 4;
        b.bins[at + 0x14..at + 0x18].copy_from_slice(&2u32.to_le_bytes());
        b.bins[at + 0x1c..at + 0x20].copy_from_slice(&lists.to_le_bytes());
        let root = b.key("ROOT", WRITTEN, &[], &[parent]);
        let hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();
        let (keys, lost) = hive
            .open("Parent")
            .unwrap()
            .unwrap()
            .subkeys_and_damage()
            .unwrap();
        let names: Vec<String> = keys.iter().map(Key::name).collect();
        assert_eq!(names, ["One", "Two"]);
        assert_eq!(lost.len(), 2);
    }

    #[test]
    fn a_time_of_zero_is_no_time() {
        assert_eq!(filetime(0), None);
        assert_eq!(filetime(WRITTEN), Some(1_767_323_045_678));
        let mut b = Builder::new();
        let root = b.key("ROOT", 0, &[], &[]);
        let hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();
        assert_eq!(hive.root().unwrap().last_write(), None);
    }

    #[test]
    fn a_value_taken_off_a_key_is_still_found_through_its_list() {
        let mut b = Builder::new();
        let kept = b.value("TEMP", Data::Text("C:\\Temp"));
        let gone = b.value("Staging", Data::Text("C:\\Staging"));
        let key = b.key("Environment", WRITTEN, &[kept, gone], &[]);
        b.remove_last_value(key, gone);
        let root = b.key("ROOT", 0, &[], &[key]);
        let hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();
        let key = hive.open("Environment").unwrap().unwrap();

        let values = key.values().unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].name, "TEMP");
        let removed = key.values_removed();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].name, "Staging");
        assert_eq!(removed[0].string().unwrap(), "C:\\Staging");

        // A key that has lost nothing has nothing to report, whatever is
        // left over in the unused end of its list.
        assert!(hive.root().unwrap().values_removed().is_empty());
    }

    #[test]
    fn a_deleted_key_gives_only_the_values_that_are_still_its_own() {
        let mut b = Builder::new();
        let kept = b.value("Path", Data::Text(r"C:\Tools\gone.exe"));
        let taken = b.value("Publisher", Data::Text("Someone"));
        let small = b.value("Start", Data::Dword(2));
        let gone = b.key("Gone", WRITTEN, &[kept, taken, small], &[]);
        let parent = b.key("Programs", 0, &[], &[]);
        b.adopt(gone, parent);
        b.free_key(gone);
        // The room of one value's record has been given to something else.
        b.reuse(taken);
        let root = b.key("ROOT", 0, &[], &[parent]);
        b.adopt(parent, root);
        let hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();

        let deleted = hive.deleted_keys();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].parent.as_deref(), Some("Programs"));
        let names: Vec<String> = deleted[0]
            .key
            .values_left()
            .into_iter()
            .map(|value| value.name)
            .collect();
        assert_eq!(names, ["Path", "Start"]);
        // A key that is there now has nothing left over to give this way.
        assert!(hive
            .open("Programs")
            .unwrap()
            .unwrap()
            .values_left()
            .is_empty());
    }

    /// 2026-01-02 03:04:05.678 UTC.
    const WRITTEN: u64 = 134_117_966_456_780_000;

    fn sample(primary: u32, secondary: u32) -> Vec<u8> {
        let mut b = Builder::new();
        let name = b.value("Name", Data::Text("notepad.exe"));
        let size = b.value("Size", Data::Qword(201_216));
        let flag = b.value("IsOsComponent", Data::Dword(1));
        let big = b.value("Blob", Data::Raw(3, vec![0xAB; 40_000]));
        let default = b.value("", Data::Text("default"));
        let child = b.key("Child", WRITTEN, &[name, size, flag, big, default], &[]);
        let other = b.key("Other", WRITTEN, &[], &[]);
        let root = b.key("ROOT", WRITTEN, &[], &[child, other]);
        b.finish(root, primary, secondary)
    }

    #[test]
    fn lists_that_point_at_one_another_are_damage_and_not_a_flood() {
        let mut b = Builder::new();
        let child = b.key("Child", WRITTEN, &[], &[]);
        let key = b.key("Parent", WRITTEN, &[], &[child]);
        // A list of lists, each of which names the one below it a thousand
        // times over: seven deep, that is more keys than there are atoms
        // to write them on, from a few kilobytes.
        let list_of = |b: &mut Builder, kind: &[u8; 2], item: u32, count: u16| {
            let mut cell = kind.to_vec();
            cell.extend_from_slice(&count.to_le_bytes());
            for _ in 0..count {
                cell.extend_from_slice(&item.to_le_bytes());
            }
            b.cell(&cell)
        };
        let mut list = list_of(&mut b, b"li", child, 1000);
        for _ in 0..6 {
            list = list_of(&mut b, b"ri", list, 1000);
        }
        let at = key as usize + 4;
        b.bins[at + 0x14..at + 0x18].copy_from_slice(&1000u32.to_le_bytes());
        b.bins[at + 0x1c..at + 0x20].copy_from_slice(&list.to_le_bytes());
        let root = b.key("ROOT", 0, &[], &[key]);
        let hive = Hive::load(b.finish(root, 1, 1), &[]).unwrap();
        let began = std::time::Instant::now();
        let read = hive.open("Parent").unwrap().unwrap().subkeys();
        assert!(read.is_err());
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn reads_keys_and_values_of_every_storage_kind() {
        let hive = Hive::load(sample(7, 7), &[]).unwrap();
        assert_eq!(hive.replay, Replay::default());
        let root = hive.root().unwrap();
        assert_eq!(root.name(), "ROOT");
        let names: Vec<String> = root.subkeys().unwrap().iter().map(Key::name).collect();
        assert_eq!(names, ["Child", "Other"]);

        let child = hive.open(r"child").unwrap().expect("names ignore case");
        assert_eq!(child.last_write(), Some(1_767_323_045_678));
        let values = child.values().unwrap();
        assert_eq!(values[0].string().as_deref(), Some("notepad.exe"));
        assert_eq!(values[1].number(), Some(201_216));
        assert_eq!(values[2].number(), Some(1));
        assert_eq!(values[3].data, vec![0xAB; 40_000], "split across segments");
        assert_eq!(values[4].name, "");
        assert!(hive.open(r"Child\Missing").unwrap().is_none());
    }

    /// A hive given as bytes someone else holds is read where it is, and
    /// is copied only when a log has something to write to it. Either way
    /// it reads as the same hive given outright does, and the bytes it was
    /// given are as they were.
    #[test]
    fn a_shared_hive_is_copied_only_if_a_log_changes_it() {
        use std::sync::Arc;
        let names = |hive: &Hive| -> Vec<String> {
            let subkeys = hive.root().unwrap().subkeys().unwrap();
            subkeys.iter().map(|key| key.name()).collect()
        };

        // Clean: nothing to replay, so nothing is copied.
        let clean = Arc::new(sample(9, 9));
        let hive = Hive::load_shared(clean.clone(), &[]).unwrap();
        assert!(matches!(hive.bins, Bins::Shared { .. }));
        assert_eq!(
            names(&hive),
            names(&Hive::load(clean.to_vec(), &[]).unwrap())
        );
        assert_eq!(names(&hive), ["Child", "Other"]);

        // Caught mid-write with no log to hand: still nothing to copy.
        let torn = Arc::new(sample(10, 9));
        let hive = Hive::load_shared(torn.clone(), &[]).unwrap();
        assert!(hive.replay.incomplete());
        assert!(matches!(hive.bins, Bins::Shared { .. }));

        // With a log that renames a key: the hive has its own copy, reads
        // as the hive given outright does, and the shared bytes are as
        // they were.
        let before = torn.to_vec();
        let bins = (torn.len() - BASE) as u32;
        let at = torn[BASE..].windows(5).position(|w| w == b"Other").unwrap();
        let start = at / PAGE * PAGE;
        let mut page = torn[BASE + start..BASE + start + PAGE].to_vec();
        page[at - start..at - start + 5].copy_from_slice(b"Final");
        let logs = [(
            "x.LOG1".to_string(),
            build::log(10, bins, &[vec![(start as u32, page)]]),
        )];
        let hive = Hive::load_shared(torn.clone(), &logs).unwrap();
        assert!(matches!(hive.bins, Bins::Owned(_)));
        assert_eq!(names(&hive), ["Child", "Final"]);
        assert_eq!(
            names(&hive),
            names(&Hive::load(before.clone(), &logs).unwrap())
        );
        assert_eq!(*torn, before);
    }

    /// Everything a hive can be asked for, as text: each key with when it
    /// was written and its values, and the deleted keys.
    fn everything(hive: &Hive) -> Vec<String> {
        fn under(key: &Key, path: &str, out: &mut Vec<String>) {
            out.push(format!(
                "{path} {:?} at {:#x}",
                key.last_write(),
                key.offset()
            ));
            for value in key.values().unwrap() {
                out.push(format!(
                    "{path} = {} {:?} {:?}",
                    value.name, value.data, value.slack
                ));
            }
            for subkey in key.subkeys().unwrap() {
                under(&subkey, &format!("{path}\\{}", subkey.name()), out);
            }
        }
        let mut out = Vec::new();
        under(&hive.root().unwrap(), "", &mut out);
        for deleted in hive.deleted_keys() {
            out.push(format!(
                "deleted {:?} {}",
                deleted.parent,
                deleted.key.name()
            ));
        }
        out
    }

    /// A shared hive of several bins holds apart only the bins its logs
    /// change, and reads as the same hive given outright does: whichever
    /// bin is changed, and where a log makes the hive longer.
    #[test]
    fn a_shared_hive_holds_apart_only_the_bins_a_log_changes() {
        use std::sync::Arc;
        // The sample's one bin, then eight more that are free space.
        let mut file = sample(10, 9);
        let first = file.len() - BASE;
        for n in 0..8usize {
            let mut bin = vec![0u8; PAGE];
            bin[..4].copy_from_slice(b"hbin");
            bin[4..8].copy_from_slice(&((first + n * PAGE) as u32).to_le_bytes());
            bin[8..12].copy_from_slice(&(PAGE as u32).to_le_bytes());
            bin[32..36].copy_from_slice(&((PAGE - 32) as u32).to_le_bytes());
            file.extend_from_slice(&bin);
        }
        let bins = (file.len() - BASE) as u32;
        let root = u32::from_le_bytes(file[36..40].try_into().unwrap());
        file[..BASE].copy_from_slice(&build::base_block(0, 10, 9, root, bins));
        let shared = Arc::new(file.clone());

        // A page of free space that holds what is left of a deleted key:
        // the sample's key "Other", cell and all.
        let at = file[BASE..].windows(5).position(|w| w == b"Other").unwrap();
        let other = file[BASE..]
            .windows(2)
            .take(at)
            .rposition(|w| w == b"nk")
            .unwrap()
            - 4;
        let size = i32::from_le_bytes(file[BASE + other..BASE + other + 4].try_into().unwrap());
        let cell = &file[BASE + other..BASE + other + size.unsigned_abs() as usize];
        let free_page = |n: usize| {
            let start = first + n * PAGE;
            let mut page = file[BASE + start..BASE + start + PAGE].to_vec();
            page[40..40 + cell.len()].copy_from_slice(cell);
            (start as u32, page)
        };
        // The page that holds "Other", with it renamed.
        let start = at / PAGE * PAGE;
        let mut renamed = file[BASE + start..BASE + start + PAGE].to_vec();
        renamed[at - start..at - start + 5].copy_from_slice(b"Final");
        // A bin more than the hive had.
        let mut grown = file[BASE + first..BASE + first + PAGE].to_vec();
        grown[4..8].copy_from_slice(&bins.to_le_bytes());

        // What each case is, its log's entries, how long the hive is after
        // them, and how many stretches are then held apart.
        type Entries = Vec<Vec<(u32, Vec<u8>)>>;
        let cases: [(&str, Entries, u32, usize); 4] = [
            ("one free bin", vec![vec![free_page(3)]], bins, 1),
            (
                "two bins side by side and one apart, in two entries",
                vec![
                    vec![free_page(1), free_page(6)],
                    vec![free_page(2), free_page(6)],
                ],
                bins,
                2,
            ),
            // Most of the hive is the first bin: it is copied whole.
            (
                "the bin the keys are in",
                vec![vec![(start as u32, renamed)]],
                bins,
                0,
            ),
            (
                "a bin more",
                vec![vec![(bins, grown), free_page(0)]],
                bins + PAGE as u32,
                2,
            ),
        ];
        for (what, entries, size_after, apart) in cases {
            let logs = [("x.LOG1".to_string(), build::log(10, size_after, &entries))];
            let outright = Hive::load(file.clone(), &logs).unwrap();
            let hive = Hive::load_shared(shared.clone(), &logs).unwrap();
            assert_eq!(hive.replay.applied, outright.replay.applied, "{what}");
            assert_eq!(everything(&hive), everything(&outright), "{what}");
            assert_eq!(hive.bins.len(), outright.bins.len(), "{what}");
            match &hive.bins {
                Bins::Shared { changed, .. } => assert_eq!(changed.len(), apart, "{what}"),
                Bins::Owned(_) => assert_eq!(apart, 0, "{what}"),
            }
            assert_eq!(*shared, file, "{what}");
        }
        // The deleted key was found in the free space a log wrote.
        let logs = [(
            "x.LOG1".to_string(),
            build::log(10, bins, &[vec![free_page(3)]]),
        )];
        let hive = Hive::load_shared(shared.clone(), &logs).unwrap();
        assert!(everything(&hive)
            .iter()
            .any(|line| line.starts_with("deleted") && line.ends_with("Other")));
    }

    #[test]
    fn replays_logs_in_order_over_a_hive_caught_mid_write() {
        let file = sample(10, 9);
        let bins = (file.len() - BASE) as u32;
        // The page holding the key "Other", with it renamed in
        // two steps by two entries in two logs.
        let at = file[BASE..].windows(5).position(|w| w == b"Other").unwrap();
        let start = at / PAGE * PAGE;
        let renamed = |to: &[u8; 5]| {
            let mut page = file[BASE + start..BASE + start + PAGE].to_vec();
            page[at - start..at - start + 5].copy_from_slice(to);
            vec![(start as u32, page)]
        };
        // One log's entries precede the other's; they are given out of order.
        let later = build::log(12, bins, &[renamed(b"Final")]);
        let mut earlier = build::log(10, bins, &[renamed(b"First"), renamed(b"Again")]);
        // Left over from an earlier pass: sound, but not next in sequence.
        earlier.extend_from_slice(&build::log(40, bins, &[renamed(b"Stale")])[SECTOR..]);

        let logs = [
            ("x.LOG2".to_string(), later),
            ("x.LOG1".to_string(), earlier),
        ];
        let hive = Hive::load(file.clone(), &logs).unwrap();
        assert!(hive.replay.needed);
        assert_eq!(
            hive.replay.applied,
            [
                AppliedLog {
                    name: "x.LOG1".into(),
                    entries: 2,
                    first_sequence: 10,
                    last_sequence: 11
                },
                AppliedLog {
                    name: "x.LOG2".into(),
                    entries: 1,
                    first_sequence: 12,
                    last_sequence: 12
                },
            ]
        );
        assert!(hive.open("Final").unwrap().is_some());
        assert!(hive.open("Other").unwrap().is_none());

        // Without its logs the hive is still read, and says what it lacks.
        let alone = Hive::load(file, &[]).unwrap();
        assert!(alone.replay.incomplete());
        assert!(alone.open("Other").unwrap().is_some());
    }

    #[test]
    fn a_log_entry_that_fails_its_hash_ends_the_replay() {
        let file = sample(10, 9);
        let bins = (file.len() - BASE) as u32;
        let page = vec![(0u32, file[BASE..BASE + PAGE].to_vec())];
        let mut log = build::log(10, bins, &[page.clone(), page]);
        let last = log.len() - 1;
        log[last - 600] ^= 0xFF;
        let hive = Hive::load(file, &[("x.LOG1".to_string(), log)]).unwrap();
        assert_eq!(hive.replay.applied[0].entries, 1);
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        assert_eq!(
            Hive::load(vec![0; 8192], &[]).err(),
            Some(HiveError::NotAHive("it does not start with \"regf\""))
        );
        // Every single-byte corruption of the contents either still reads
        // or is refused; none may panic or hang.
        let file = sample(7, 7);
        for at in (BASE..BASE + 1024).step_by(3) {
            let mut bad = file.clone();
            bad[at] ^= 0xFF;
            if let Ok(hive) = Hive::load(bad, &[]) {
                if let Ok(root) = hive.root() {
                    for key in root.subkeys().unwrap_or_default() {
                        let _ = key.name();
                        let _ = key.values();
                    }
                }
            }
        }
        // The same of a shared hive that a log writes to, with the damage
        // in the hive, where its bins say how long they are, or in the log.
        let file = sample(10, 9);
        let bins = (file.len() - BASE) as u32;
        let page = file[BASE..BASE + PAGE].to_vec();
        let log = build::log(10, bins, &[vec![(0, page)]]);
        for at in (0..600).step_by(7) {
            let mut bad = file.clone();
            bad[BASE + at % 64] ^= 0xFF;
            let mut bad_log = log.clone();
            bad_log[SECTOR + at] ^= 0xFF;
            for (hive, log) in [(&bad, &log), (&file, &bad_log), (&bad, &bad_log)] {
                let logs = [("x.LOG1".to_string(), log.clone())];
                if let Ok(hive) = Hive::load_shared(std::sync::Arc::new(hive.clone()), &logs) {
                    let _ = hive.deleted_keys();
                    if let Ok(root) = hive.root() {
                        for key in root.subkeys().unwrap_or_default() {
                            let _ = key.name();
                            let _ = key.values();
                        }
                    }
                }
            }
        }
    }
}
