//! The index of every folder on an NTFS volume (`$I30`), gathered into one
//! stream to be kept and parsed.
//!
//! A folder's list of what is in it is an index, named `$I30`, kept in the
//! folder's own record (`$INDEX_ROOT`) while it is small and in clusters of
//! its own (`$INDEX_ALLOCATION`, in records of 4 KiB) once it is not. When
//! a file is deleted or a folder shrinks, the entries move up and what was
//! there is left behind in the unused part of the index record, so an
//! index can still name files that are gone.
//!
//! No one can open a folder's index. So the volume's file table is read
//! record by record, and for each folder in use its index root, the bitmap
//! saying which index records are in use, and its index records read from
//! where they lie on the volume, are written one folder after another:
//!
//! ```text
//! "FKI30v1\0"
//! for each folder:
//!   "I30D"            4 bytes
//!   block length      u64, the whole block, this header included
//!   record            u64, the folder's record in the file table
//!   sequence          u16
//!   name length       u16, in UTF-16 units
//!   parent            u64, the parent's reference (record and sequence)
//!   root length       u32
//!   bitmap length     u32
//!   records length    u64
//!   note length       u32
//!   name              UTF-16
//!   root              the $INDEX_ROOT value, as stored
//!   bitmap            the $BITMAP value
//!   records           the $INDEX_ALLOCATION stream, as on the volume
//!   note              UTF-8: why something of the folder could not be read
//! ```
//!
//! Folders whose index is all in their own record come first, in the order
//! of their records in the file table. Those with index records come after
//! the whole table has been read, in the order their index records lie on
//! the volume: a disk that seeks is then read from one end to the other,
//! not back and forth between the table and each folder.

use std::collections::HashMap;
use std::io::{self, Read};

use crate::rawread::{attribute_name, fixed_record, runs_at, RawFile, ReadAt, Run};

pub const MAGIC: &[u8; 8] = b"FKI30v1\0";
pub const BLOCK: &[u8; 4] = b"I30D";
pub const HEADER: usize = 52;

/// A stream of an index: held in the record, or where it lies.
enum Stream {
    Held(Vec<u8>),
    Parts(Vec<Part>),
}

/// One part of a non-resident stream, from one record.
struct Part {
    lowest: u64,
    runs: Vec<Run>,
    /// Allocated, length, initialized: given by the first part only.
    sizes: Option<(u64, u64, u64)>,
}

#[derive(Default)]
struct Folder {
    sequence: u16,
    /// Whether the folder's own record has been read.
    seen: bool,
    is_folder: bool,
    names: Vec<Vec<u8>>,
    root: Option<Vec<u8>>,
    bitmap: Option<Stream>,
    records: Vec<Part>,
    problems: Vec<String>,
}

/// Reads a volume's file table and gives every folder's index, as above.
pub struct Collector<M: Read, V: ReadAt> {
    mft: M,
    volume: Planned<V>,
    cluster_size: u64,
    record_size: usize,
    entry: u64,
    /// Folders that have attributes in other records, gathered until the
    /// whole table has been read.
    pending: HashMap<u64, Folder>,
    /// Folders whose index records are yet to be read, with the cluster
    /// they start at: read once the whole table has been, in the order
    /// they lie on the volume, so that a disk that seeks is read from one
    /// end to the other and not back and forth.
    waiting: Vec<(u64, u64, Folder)>,
    table_read: bool,
    table_time: std::time::Duration,
    table_bytes: u64,
    folders_waiting: u64,
    out: Vec<u8>,
    at: usize,
    started: bool,
    finished: bool,
}

impl<M: Read, V: ReadAt> Collector<M, V> {
    pub fn new(mft: M, volume: V, cluster_size: u64) -> Self {
        Collector {
            mft,
            volume: Planned::new(volume, cluster_size),
            cluster_size,
            record_size: 0,
            entry: 0,
            pending: HashMap::new(),
            waiting: Vec::new(),
            table_read: false,
            table_time: std::time::Duration::ZERO,
            table_bytes: 0,
            folders_waiting: 0,
            out: Vec::new(),
            at: 0,
            started: false,
            finished: false,
        }
    }

    /// The next record of the table, or `None` at its end.
    fn next_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        let began = std::time::Instant::now();
        let record = self.next_record_untimed();
        self.table_time += began.elapsed();
        if let Ok(Some(record)) = &record {
            self.table_bytes += record.len() as u64;
        }
        record
    }

    /// What the work came to: for seeing where the time goes.
    pub fn stats(&self) -> Stats {
        Stats {
            table_seconds: self.table_time.as_secs_f64(),
            table_bytes: self.table_bytes,
            volume_seconds: self.volume.time.as_secs_f64(),
            volume_reads: self.volume.reads,
            volume_bytes: self.volume.bytes,
            folders_waiting: self.folders_waiting,
            spans: self.volume.spans.len() as u64,
            gap: self.volume.gap,
        }
    }

    fn next_record_untimed(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.record_size == 0 {
            // The first record says how long a record is.
            let mut first = vec![0u8; 1024];
            if !read_whole(&mut self.mft, &mut first)? {
                return Ok(None);
            }
            let size = u32::from_le_bytes(first[0x1C..0x20].try_into().expect("4 bytes")) as usize;
            self.record_size = if (1024..=65536).contains(&size) && size.is_power_of_two() {
                size
            } else {
                1024
            };
            if self.record_size > 1024 {
                let mut rest = vec![0u8; self.record_size - 1024];
                if !read_whole(&mut self.mft, &mut rest)? {
                    return Ok(None);
                }
                first.extend(rest);
            }
            return Ok(Some(first));
        }
        let mut record = vec![0u8; self.record_size];
        Ok(read_whole(&mut self.mft, &mut record)?.then_some(record))
    }

    fn take(&mut self, record: &[u8]) -> io::Result<()> {
        let entry = self.entry;
        self.entry += 1;
        let Ok(fixed) = fixed_record(record) else {
            return Ok(());
        };
        let u16_at = |at: usize| u16::from_le_bytes([fixed[at], fixed[at + 1]]);
        let flags = u16_at(0x16);
        if flags & 1 == 0 {
            return Ok(());
        }
        let base =
            u64::from_le_bytes(fixed[0x20..0x28].try_into().expect("8 bytes")) & 0xFFFF_FFFF_FFFF;
        let owner = if base == 0 { entry } else { base };
        let mut found = Folder::default();
        let mut listed = false;
        let mut at = u16_at(0x14) as usize;
        while at + 16 <= fixed.len() {
            let kind = u32::from_le_bytes(fixed[at..at + 4].try_into().expect("4 bytes"));
            let length =
                u32::from_le_bytes(fixed[at + 4..at + 8].try_into().expect("4 bytes")) as usize;
            if kind == 0xFFFF_FFFF || length < 16 || at + length > fixed.len() {
                break;
            }
            let non_resident = fixed[at + 8] == 1;
            let value = || -> Option<Vec<u8>> {
                let size =
                    u32::from_le_bytes(fixed.get(at + 0x10..at + 0x14)?.try_into().ok()?) as usize;
                let offset = u16::from_le_bytes([fixed[at + 0x14], fixed[at + 0x15]]) as usize;
                fixed
                    .get(at + offset..at + offset + size)
                    .filter(|_| offset + size <= length)
                    .map(<[u8]>::to_vec)
            };
            let is_i30 = || attribute_name(&fixed, at).as_deref() == Some("$I30");
            match kind {
                0x20 => listed = true,
                0x30 if !non_resident => found.names.extend(value()),
                0x90 if !non_resident && is_i30() => found.root = value(),
                0xA0 if non_resident && is_i30() => match part(&fixed, at) {
                    Ok(part) => found.records.push(part),
                    Err(why) => found
                        .problems
                        .push(format!("where its index records lie cannot be read: {why}")),
                },
                0xB0 if is_i30() => {
                    found.bitmap = if non_resident {
                        match part(&fixed, at) {
                            Ok(part) => Some(Stream::Parts(vec![part])),
                            Err(why) => {
                                found.problems.push(format!(
                                    "where its index bitmap lies cannot be read: {why}"
                                ));
                                None
                            }
                        }
                    } else {
                        value().map(Stream::Held)
                    }
                }
                _ => {}
            }
            at += length;
        }
        if base == 0 {
            found.sequence = u16_at(0x10);
            found.seen = true;
            found.is_folder = flags & 2 != 0;
        }
        let gathered = match self.pending.remove(&owner) {
            Some(mut earlier) => {
                earlier.names.extend(found.names);
                earlier.root = earlier.root.or(found.root);
                earlier.bitmap = earlier.bitmap.or(found.bitmap);
                earlier.records.extend(found.records);
                earlier.problems.extend(found.problems);
                if found.seen {
                    earlier.sequence = found.sequence;
                    earlier.seen = true;
                    earlier.is_folder = found.is_folder;
                }
                earlier
            }
            None => found,
        };
        if base == 0 && !gathered.is_folder {
            return Ok(());
        }
        // A folder whose record lists attributes kept in other records is
        // written once the whole table has been read; any other, now.
        if base == 0 && !listed && gathered.root.is_some() {
            self.write_or_wait(owner, gathered)
        } else {
            if base != 0
                && gathered.names.is_empty()
                && gathered.root.is_none()
                && gathered.records.is_empty()
                && gathered.bitmap.is_none()
                && !gathered.seen
            {
                return Ok(());
            }
            self.pending.insert(owner, gathered);
            Ok(())
        }
    }

    /// Reads a stream given in parts from the volume.
    fn read_parts(&mut self, mut parts: Vec<Part>) -> Result<Vec<u8>, String> {
        parts.sort_by_key(|part| part.lowest);
        let mut runs: Vec<Run> = Vec::new();
        let mut sizes = None;
        for part in parts {
            let expected = runs.last().map_or(0, |run| run.vcn + run.clusters);
            if part.runs.first().is_some_and(|run| run.vcn != expected) {
                return Err("its parts do not follow on from one another".into());
            }
            sizes = sizes.or(part.sizes);
            runs.extend(part.runs);
        }
        let (_, size, initialized) = sizes.ok_or("no part gives its length")?;
        let mut bytes = Vec::new();
        RawFile::new(&mut self.volume, runs, self.cluster_size, size, initialized)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|e| e.to_string())?;
        Ok(bytes)
    }

    /// Writes a folder whose index is all in its record now; one with index
    /// records to read is set aside until the table has been read.
    fn write_or_wait(&mut self, entry: u64, folder: Folder) -> io::Result<()> {
        let on_volume = |parts: &[Part]| {
            parts
                .iter()
                .flat_map(|part| part.runs.iter())
                .filter_map(|run| run.lcn)
                .min()
        };
        let place = on_volume(&folder.records).or(match &folder.bitmap {
            Some(Stream::Parts(parts)) => on_volume(parts),
            _ => None,
        });
        match place {
            Some(lcn) => {
                self.waiting.push((lcn, entry, folder));
                Ok(())
            }
            None => self.write(entry, folder),
        }
    }

    fn write(&mut self, entry: u64, mut folder: Folder) -> io::Result<()> {
        let (parent, name) = best_name(&folder.names).unwrap_or((0, Vec::new()));
        let root = folder.root.take().unwrap_or_default();
        let bitmap = match folder.bitmap.take() {
            None => Vec::new(),
            Some(Stream::Held(bytes)) => bytes,
            Some(Stream::Parts(parts)) => self.read_parts(parts).unwrap_or_else(|why| {
                folder
                    .problems
                    .push(format!("its index bitmap cannot be read: {why}"));
                Vec::new()
            }),
        };
        let records = if folder.records.is_empty() {
            Vec::new()
        } else {
            let parts = std::mem::take(&mut folder.records);
            self.read_parts(parts).unwrap_or_else(|why| {
                folder
                    .problems
                    .push(format!("its index records cannot be read: {why}"));
                Vec::new()
            })
        };
        if folder.root.is_none() && root.is_empty() {
            folder.problems.push("it has no index root".into());
        }
        let note = folder.problems.join("; ");
        let length = HEADER + name.len() + root.len() + bitmap.len() + records.len() + note.len();
        let out = &mut self.out;
        out.extend_from_slice(BLOCK);
        out.extend((length as u64).to_le_bytes());
        out.extend(entry.to_le_bytes());
        out.extend(folder.sequence.to_le_bytes());
        out.extend(((name.len() / 2) as u16).to_le_bytes());
        out.extend(parent.to_le_bytes());
        out.extend((root.len() as u32).to_le_bytes());
        out.extend((bitmap.len() as u32).to_le_bytes());
        out.extend((records.len() as u64).to_le_bytes());
        out.extend((note.len() as u32).to_le_bytes());
        out.extend(name);
        out.extend(root);
        out.extend(bitmap);
        out.extend(records);
        out.extend(note.as_bytes());
        Ok(())
    }

    /// Fills `out` with the next folders, or finishes.
    fn produce(&mut self) -> io::Result<()> {
        self.out.clear();
        self.at = 0;
        if !self.started {
            self.started = true;
            self.out.extend_from_slice(MAGIC);
            return Ok(());
        }
        while self.out.is_empty() {
            if self.table_read {
                // One folder at a time, from the start of the volume on.
                match self.waiting.pop() {
                    Some((_, entry, folder)) => self.write(entry, folder)?,
                    None => {
                        self.finished = true;
                        return Ok(());
                    }
                }
                continue;
            }
            match self.next_record()? {
                Some(record) => self.take(&record)?,
                None => {
                    let mut left: Vec<(u64, Folder)> = self
                        .pending
                        .drain()
                        .filter(|(_, folder)| folder.seen && folder.is_folder)
                        .collect();
                    left.sort_by_key(|(entry, _)| *entry);
                    for (entry, folder) in left {
                        self.write_or_wait(entry, folder)?;
                    }
                    let runs: Vec<Run> = self
                        .waiting
                        .iter()
                        .flat_map(|(_, _, folder)| {
                            let bitmap: &[Part] = match &folder.bitmap {
                                Some(Stream::Parts(parts)) => parts,
                                _ => &[],
                            };
                            folder
                                .records
                                .iter()
                                .chain(bitmap)
                                .flat_map(|part| part.runs.iter())
                        })
                        .copied()
                        .collect();
                    self.volume.plan(runs);
                    self.folders_waiting = self.waiting.len() as u64;
                    // Taken from the end, so the furthest first here.
                    self.waiting.sort_by_key(|w| std::cmp::Reverse((w.0, w.1)));
                    self.table_read = true;
                }
            }
        }
        Ok(())
    }
}

impl<M: Read, V: ReadAt> Read for Collector<M, V> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.at < self.out.len() {
                let n = buf.len().min(self.out.len() - self.at);
                buf[..n].copy_from_slice(&self.out[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if self.finished {
                return Ok(0);
            }
            self.produce()?;
        }
    }
}

/// Where on the volume a read may take more than it was asked for: a
/// stretch that holds several of the places to be read, with gaps between
/// them small enough that reading through a gap costs less than the wait
/// for the disk to come round to the next place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    start: u64,
    end: u64,
}

/// The gaps tried between two places to be read that are read through:
/// from none to 1 MiB.
const GAPS: [u64; 8] = [
    0,
    16 << 10,
    32 << 10,
    64 << 10,
    128 << 10,
    256 << 10,
    512 << 10,
    1 << 20,
];
/// What one more read is taken to cost, and how fast a disk is taken to
/// read, in choosing the gap: a read of each of a spinning disk's places in
/// order costs about a millisecond (measured: 143,000 in 120 s), and it
/// reads about 110 MB a second. The ratio between them, about 100 KiB of
/// reading for one read saved, is much the same on a disk that does not
/// seek.
const READ_COST_SECONDS: f64 = 0.001;
const BYTES_PER_SECOND: f64 = 110_000_000.0;
/// The most one read takes: 16 MiB.
const SPAN: u64 = 16 << 20;

/// The stretches to read the places `runs` give in, in bytes on the
/// volume, sorted.
fn spans(mut runs: Vec<Run>, cluster_size: u64, gap: u64) -> Vec<Span> {
    runs.retain(|run| run.lcn.is_some());
    runs.sort_by_key(|run| run.lcn);
    let mut out: Vec<Span> = Vec::new();
    for run in runs {
        let start = run.lcn.expect("kept") * cluster_size;
        let end = start + run.clusters * cluster_size;
        match out.last_mut() {
            Some(last) if start <= last.end + gap && end.max(last.end) - last.start <= SPAN => {
                last.end = last.end.max(end);
            }
            _ => out.push(Span { start, end }),
        }
    }
    out
}

/// A volume read through the stretches of a plan: a read inside one reads
/// the whole stretch once and is answered from it, as are the reads after
/// it inside the same stretch. Any other read goes to the volume as asked.
struct Planned<V: ReadAt> {
    volume: V,
    cluster_size: u64,
    spans: Vec<Span>,
    held: Option<(Span, Vec<u8>)>,
    gap: u64,
    reads: u64,
    bytes: u64,
    time: std::time::Duration,
}

impl<V: ReadAt> Planned<V> {
    fn new(volume: V, cluster_size: u64) -> Self {
        Planned {
            volume,
            cluster_size,
            spans: Vec::new(),
            held: None,
            gap: 0,
            reads: 0,
            bytes: 0,
            time: std::time::Duration::ZERO,
        }
    }

    /// The stretches to read in: with whichever gap is quickest to read,
    /// counting each read and each byte (see `READ_COST_SECONDS`).
    fn plan(&mut self, runs: Vec<Run>) {
        let cost = |spans: &[Span]| {
            let bytes: u64 = spans.iter().map(|span| span.end - span.start).sum();
            spans.len() as f64 * READ_COST_SECONDS + bytes as f64 / BYTES_PER_SECOND
        };
        let (gap, best) = GAPS
            .iter()
            .map(|&gap| (gap, spans(runs.clone(), self.cluster_size, gap)))
            .min_by(|a, b| cost(&a.1).total_cmp(&cost(&b.1)))
            .expect("gaps to try");
        self.gap = gap;
        self.spans = best;
    }
}

impl<V: ReadAt> Planned<V> {
    fn timed(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let began = std::time::Instant::now();
        let read = self.volume.read_at(offset, buf);
        self.time += began.elapsed();
        self.reads += 1;
        self.bytes += buf.len() as u64;
        read
    }
}

impl<V: ReadAt> ReadAt for Planned<V> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset + buf.len() as u64;
        let inside = |span: &Span| span.start <= offset && end <= span.end;
        if !self.held.as_ref().is_some_and(|(span, _)| inside(span)) {
            let at = self.spans.partition_point(|span| span.end <= offset);
            match self.spans.get(at).copied().filter(|span| inside(span)) {
                Some(span) if span.end - span.start <= SPAN => {
                    let mut bytes = vec![0u8; (span.end - span.start) as usize];
                    self.timed(span.start, &mut bytes)?;
                    self.held = Some((span, bytes));
                }
                _ => return self.timed(offset, buf),
            }
        }
        let (span, bytes) = self.held.as_ref().expect("held");
        let from = (offset - span.start) as usize;
        buf.copy_from_slice(&bytes[from..from + buf.len()]);
        Ok(())
    }
}

/// Where a collector's time went: reading the file table, and reading the
/// volume for index records (how often, and how much).
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub table_seconds: f64,
    pub table_bytes: u64,
    pub volume_seconds: f64,
    pub volume_reads: u64,
    pub volume_bytes: u64,
    pub folders_waiting: u64,
    pub spans: u64,
    pub gap: u64,
}

/// Fills `buf`; false if the stream ended first.
fn read_whole(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut done = 0;
    while done < buf.len() {
        match reader.read(&mut buf[done..]) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// The part of a non-resident attribute at `at` of a fixed record.
fn part(fixed: &[u8], at: usize) -> Result<Part, &'static str> {
    let word = |from: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            fixed.get(from..from + 8)?.try_into().ok()?,
        ))
    };
    let lowest = word(at + 0x10).ok_or("ran off the record")?;
    let (runs, _) = runs_at(fixed, at)?;
    let sizes = (lowest == 0)
        .then(|| Some((word(at + 0x28)?, word(at + 0x30)?, word(at + 0x38)?)))
        .flatten();
    Ok(Part {
        lowest,
        runs,
        sizes,
    })
}

/// A folder's name and parent, from its $FILE_NAME values: the long name
/// where it has one besides its short one.
fn best_name(names: &[Vec<u8>]) -> Option<(u64, Vec<u8>)> {
    let read = |value: &Vec<u8>| -> Option<(u8, u64, Vec<u8>)> {
        let length = *value.get(0x40)? as usize;
        let namespace = *value.get(0x41)?;
        let name = value.get(0x42..0x42 + 2 * length)?.to_vec();
        Some((
            namespace,
            u64::from_le_bytes(value.get(..8)?.try_into().ok()?),
            name,
        ))
    };
    let all: Vec<_> = names.iter().filter_map(read).collect();
    // Short (DOS) names are namespace 2; anything else is preferred.
    all.iter()
        .find(|(namespace, ..)| *namespace != 2)
        .or_else(|| all.first())
        .map(|(_, parent, name)| (*parent, name.clone()))
}

/// Opens the indexes of every folder on the volume `path` is on (a path
/// naming `$I30` at the volume's root).
#[cfg(any(windows, forensickle_typecheck))]
pub fn open(path: &std::path::Path) -> io::Result<Box<dyn Read>> {
    let root = path
        .parent()
        .ok_or_else(|| io::Error::other("no volume in the path"))?;
    let mft = crate::rawread::open(&root.join("$MFT"))?;
    let (volume, cluster_size) = crate::rawread::volume_reader(&root.to_string_lossy())?;
    Ok(Box::new(Collector::new(mft, volume, cluster_size)))
}

/// A collector for the volume `path` is on, reading the table given, or
/// the volume's own where none is.
#[cfg(any(windows, forensickle_typecheck))]
pub fn collector(
    path: &std::path::Path,
    table: Option<Box<dyn Read>>,
) -> io::Result<Collector<Box<dyn Read>, Box<dyn ReadAt>>> {
    let root = path
        .parent()
        .ok_or_else(|| io::Error::other("no volume in the path"))?;
    let mft = match table {
        Some(table) => table,
        None => crate::rawread::open(&root.join("$MFT"))?,
    };
    let (volume, cluster_size) = crate::rawread::volume_reader(&root.to_string_lossy())?;
    Ok(Collector::new(mft, volume, cluster_size))
}

/// As `open`, with the volume's file table read already: from a copy of it.
#[cfg(any(windows, forensickle_typecheck))]
pub fn open_with_table(path: &std::path::Path, table: Box<dyn Read>) -> io::Result<Box<dyn Read>> {
    let root = path
        .parent()
        .ok_or_else(|| io::Error::other("no volume in the path"))?;
    let (volume, cluster_size) = crate::rawread::volume_reader(&root.to_string_lossy())?;
    Ok(Box::new(Collector::new(table, volume, cluster_size)))
}

#[cfg(not(any(windows, forensickle_typecheck)))]
pub fn open_with_table(
    _path: &std::path::Path,
    _table: Box<dyn Read>,
) -> io::Result<Box<dyn Read>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reading folders' indexes is only implemented for Windows",
    ))
}

#[cfg(not(any(windows, forensickle_typecheck)))]
pub fn open(_path: &std::path::Path) -> io::Result<Box<dyn Read>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reading folders' indexes is only implemented for Windows",
    ))
}

/// Whether `path` names the indexes of a volume's folders: `$I30` at its
/// root.
pub fn names_indexes(path: &std::path::Path) -> bool {
    let text = path.to_string_lossy();
    text.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("$I30"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const CLUSTER: u64 = 4096;

    /// A volume of clusters each filled with its own number.
    pub struct Clusters;

    impl ReadAt for Clusters {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((offset + i as u64) / CLUSTER) as u8;
            }
            Ok(())
        }
    }

    pub fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A $FILE_NAME value.
    pub fn file_name(parent: u64, name: &str, namespace: u8) -> Vec<u8> {
        let mut value = vec![0u8; 0x42];
        value[..8].copy_from_slice(&parent.to_le_bytes());
        value[0x40] = name.encode_utf16().count() as u8;
        value[0x41] = namespace;
        value.extend(utf16(name));
        value
    }

    /// A 1024-byte record with the given attributes: (type, name, value or
    /// run list, non-resident, lowest cluster).
    pub fn record(
        flags: u16,
        base: u64,
        attributes: &[(u32, &str, Vec<u8>, bool, u64)],
    ) -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        r[..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[0x10..0x12].copy_from_slice(&7u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        r[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        let mut at = 0x38;
        for (kind, name, body, non_resident, lowest) in attributes {
            let header = if *non_resident { 0x40 } else { 0x18 };
            let name = utf16(name);
            let content = header + name.len();
            let length = (content + body.len() + 7) & !7;
            r[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            r[at + 4..at + 8].copy_from_slice(&(length as u32).to_le_bytes());
            r[at + 8] = u8::from(*non_resident);
            r[at + 9] = (name.len() / 2) as u8;
            r[at + 10..at + 12].copy_from_slice(&(header as u16).to_le_bytes());
            r[at + header..at + content].copy_from_slice(&name);
            if *non_resident {
                // The body is the run list.
                r[at + 0x10..at + 0x18].copy_from_slice(&lowest.to_le_bytes());
                r[at + 0x20..at + 0x22].copy_from_slice(&(content as u16).to_le_bytes());
                r[at + content..at + content + body.len()].copy_from_slice(body);
            } else {
                r[at + 0x10..at + 0x14].copy_from_slice(&(body.len() as u32).to_le_bytes());
                r[at + 0x14..at + 0x16].copy_from_slice(&(content as u16).to_le_bytes());
                r[at + content..at + content + body.len()].copy_from_slice(body);
            }
            at += length;
        }
        r[at..at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        r
    }

    /// Sets a non-resident attribute's last cluster and sizes, found by type.
    pub fn sized(mut r: Vec<u8>, kind: u32, last: u64, size: u64) -> Vec<u8> {
        let mut at = 0x38;
        loop {
            let k = u32::from_le_bytes(r[at..at + 4].try_into().unwrap());
            let length = u32::from_le_bytes(r[at + 4..at + 8].try_into().unwrap()) as usize;
            if k == kind {
                r[at + 0x18..at + 0x20].copy_from_slice(&last.to_le_bytes());
                for field in [0x28, 0x30, 0x38] {
                    r[at + field..at + field + 8].copy_from_slice(&size.to_le_bytes());
                }
                return r;
            }
            at += length;
        }
    }

    /// The folders a collector gives: (record, name, parent, root, bitmap,
    /// records, note).
    pub type Block = (u64, String, u64, Vec<u8>, Vec<u8>, Vec<u8>, String);

    pub fn blocks(bytes: &[u8]) -> Vec<Block> {
        assert_eq!(&bytes[..8], MAGIC);
        let mut out = Vec::new();
        let mut at = 8;
        while at < bytes.len() {
            assert_eq!(&bytes[at..at + 4], BLOCK);
            let u64_at =
                |from: usize| u64::from_le_bytes(bytes[from..from + 8].try_into().unwrap());
            let u32_at = |from: usize| {
                u32::from_le_bytes(bytes[from..from + 4].try_into().unwrap()) as usize
            };
            let length = u64_at(at + 4) as usize;
            let entry = u64_at(at + 12);
            let units = u16::from_le_bytes([bytes[at + 22], bytes[at + 23]]) as usize;
            let parent = u64_at(at + 24);
            let (root, bitmap, records, note) = (
                u32_at(at + 32),
                u32_at(at + 36),
                u64_at(at + 40) as usize,
                u32_at(at + 48),
            );
            let mut p = at + HEADER;
            let name: Vec<u16> = bytes[p..p + units * 2]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            p += units * 2;
            let take = |p: &mut usize, n: usize| {
                let v = bytes[*p..*p + n].to_vec();
                *p += n;
                v
            };
            let root_b = take(&mut p, root);
            let bitmap_b = take(&mut p, bitmap);
            let records_b = take(&mut p, records);
            let note_b = take(&mut p, note);
            assert_eq!(p, at + length);
            out.push((
                entry,
                String::from_utf16_lossy(&name),
                parent,
                root_b,
                bitmap_b,
                records_b,
                String::from_utf8(note_b).unwrap(),
            ));
            at += length;
        }
        out
    }

    fn collect(table: Vec<Vec<u8>>) -> Vec<u8> {
        let mft = std::io::Cursor::new(table.concat());
        let mut out = Vec::new();
        Collector::new(mft, Clusters, CLUSTER)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn each_folder_in_use_is_given_with_its_index() {
        let folder = 0x3;
        let root = b"root value".to_vec();
        let table = vec![
            // 0: a file, not a folder.
            record(1, 0, &[(0x30, "", file_name(5, "a.txt", 1), false, 0)]),
            // 1: a folder with a long and a short name, a root, a bitmap
            // and two clusters of index records at cluster 9.
            sized(
                record(
                    folder,
                    0,
                    &[
                        (0x30, "", file_name(5, "PROGRA~1", 2), false, 0),
                        (0x30, "", file_name(5, "Program Files", 1), false, 0),
                        (0x90, "$I30", root.clone(), false, 0),
                        (0xA0, "$I30", vec![0x11, 0x02, 0x09, 0x00], true, 0),
                        (0xB0, "$I30", vec![0x03], false, 0),
                    ],
                ),
                0xA0,
                1,
                2 * CLUSTER,
            ),
            // 2: a folder no longer in use.
            record(2, 0, &[(0x90, "$I30", root.clone(), false, 0)]),
            // 3: a small folder, all in its root.
            record(
                folder,
                0,
                &[
                    (0x30, "", file_name(1, "small", 1), false, 0),
                    (0x90, "$I30", b"r".to_vec(), false, 0),
                ],
            ),
            // 4: an empty record.
            vec![0u8; 1024],
        ];
        let found = blocks(&collect(table));
        assert_eq!(found.len(), 2);
        // The small folder, all in its root, comes first; the folder with
        // index records once the table has been read.
        assert_eq!(found[0].0, 3);
        let (entry, name, parent, r, bitmap, records, note) = &found[1];
        assert_eq!((*entry, name.as_str(), *parent), (1, "Program Files", 5));
        assert_eq!(r, &root);
        assert_eq!(bitmap, &[3]);
        assert_eq!(records.len(), 2 * CLUSTER as usize);
        assert!(records[..CLUSTER as usize].iter().all(|&b| b == 9));
        assert!(records[CLUSTER as usize..].iter().all(|&b| b == 10));
        assert_eq!(note, "");
        assert_eq!(
            (found[0].0, found[0].1.as_str(), found[0].5.len()),
            (3, "small", 0)
        );
    }

    #[test]
    fn a_folder_spread_over_records_is_put_together() {
        // Records 1 and 2 hold the two parts of the index records of the
        // folder at record 3, whose own record lists them: the second part
        // (clusters 2 and 3 of the stream, at 20) and the first (clusters 0
        // and 1, at 30, with the sizes).
        let mut second = record(
            1,
            3,
            &[(0xA0, "$I30", vec![0x11, 0x02, 0x14, 0x00], true, 2)],
        );
        second = sized(second, 0xA0, 3, 0);
        let first = sized(
            record(
                1,
                3,
                &[(0xA0, "$I30", vec![0x11, 0x02, 0x1E, 0x00], true, 0)],
            ),
            0xA0,
            1,
            4 * CLUSTER,
        );
        let folder = record(
            3,
            0,
            &[
                (0x20, "", vec![0; 8], false, 0),
                (0x30, "", file_name(5, "big", 1), false, 0),
                (0x90, "$I30", b"root".to_vec(), false, 0),
            ],
        );
        let table = vec![vec![0u8; 1024], second, first, folder];
        let found = blocks(&collect(table));
        assert_eq!(found.len(), 1);
        let (entry, name, _, _, _, records, note) = &found[0];
        assert_eq!((*entry, name.as_str()), (3, "big"));
        assert_eq!(note, "");
        let c = CLUSTER as usize;
        assert_eq!(records.len(), 4 * c);
        assert_eq!(
            (records[0], records[c], records[2 * c], records[3 * c]),
            (30, 31, 20, 21)
        );
    }

    #[test]
    fn index_records_are_read_in_the_order_they_lie_on_the_volume() {
        let folder = |name: &str, cluster: u8| {
            sized(
                record(
                    3,
                    0,
                    &[
                        (0x30, "", file_name(5, name, 1), false, 0),
                        (0x90, "$I30", b"root".to_vec(), false, 0),
                        (0xA0, "$I30", vec![0x11, 0x01, cluster, 0x00], true, 0),
                    ],
                ),
                0xA0,
                0,
                CLUSTER,
            )
        };
        let table = vec![folder("far", 90), folder("near", 10), folder("middle", 50)];
        let found = blocks(&collect(table));
        let names: Vec<&str> = found.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(names, ["near", "middle", "far"]);
        assert!(found.iter().all(|f| f.5.len() == CLUSTER as usize));
        assert_eq!(found[0].5[0], 10);
    }

    /// A volume that counts its reads.
    struct Counted(Vec<(u64, usize)>);

    impl ReadAt for Counted {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            self.0.push((offset, buf.len()));
            Clusters.read_at(offset, buf)
        }
    }

    #[test]
    fn places_close_together_are_read_in_one_go() {
        let run = |lcn: u64, clusters: u64| Run {
            vcn: 0,
            clusters,
            lcn: Some(lcn),
        };
        // Clusters 10, 12 and 100 are near enough to read as one; 10000 is
        // not; a sparse run is not on the volume at all.
        let sparse = Run {
            vcn: 0,
            clusters: 5,
            lcn: None,
        };
        let plan = spans(
            vec![run(100, 1), run(10, 1), run(10_000, 2), run(12, 1), sparse],
            CLUSTER,
            1 << 20,
        );
        assert_eq!(
            plan,
            [
                Span {
                    start: 10 * CLUSTER,
                    end: 101 * CLUSTER
                },
                Span {
                    start: 10_000 * CLUSTER,
                    end: 10_002 * CLUSTER
                },
            ]
        );
        let mut volume = Planned::new(Counted(Vec::new()), CLUSTER);
        volume.spans = plan;
        let mut buf = vec![0u8; CLUSTER as usize];
        for lcn in [10, 12, 100, 10_000, 10_001, 5] {
            volume.read_at(lcn * CLUSTER, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == lcn as u8), "cluster {lcn}");
        }
        // One read for each stretch, and the read outside both as asked.
        assert_eq!(
            volume.volume.0,
            [
                (10 * CLUSTER, 91 * CLUSTER as usize),
                (10_000 * CLUSTER, 2 * CLUSTER as usize),
                (5 * CLUSTER, CLUSTER as usize)
            ]
        );
    }

    #[test]
    fn the_gap_read_through_is_the_quickest() {
        let run = |lcn: u64| Run {
            vcn: 0,
            clusters: 1,
            lcn: Some(lcn),
        };
        // Places 8 KiB apart: reading straight through is quickest.
        let mut close = Planned::new(Clusters, CLUSTER);
        close.plan((0..1000).map(|i| run(i * 2)).collect());
        assert_eq!(
            close.spans.len(),
            1000 * 2 * CLUSTER as usize / SPAN as usize + 1
        );
        assert!(close.gap > 0);
        // Places 800 KiB apart: each read on its own, nothing between.
        let mut far = Planned::new(Clusters, CLUSTER);
        far.plan((0..1000).map(|i| run(i * 200)).collect());
        assert_eq!(far.spans.len(), 1000);
        assert_eq!(far.gap, 0);
        // A mixture: the 1 MiB gap would read the far ones' gaps too.
        let mut mixed = Planned::new(Clusters, CLUSTER);
        let mut runs: Vec<Run> = (0..1000).map(|i| run(i * 2)).collect();
        runs.extend((0..1000).map(|i| run(1_000_000 + i * 200)));
        mixed.plan(runs);
        assert!(mixed.gap < 1 << 20, "gap {}", mixed.gap);
    }

    #[test]
    fn index_records_that_cannot_be_read_are_noted() {
        // A list of where the records lie that is cut short.
        let table = vec![sized(
            record(
                3,
                0,
                &[
                    (0x30, "", file_name(5, "odd", 1), false, 0),
                    (0x90, "$I30", b"root".to_vec(), false, 0),
                    (0xA0, "$I30", vec![0x38, 0x01], true, 0),
                ],
            ),
            0xA0,
            0,
            CLUSTER,
        )];
        let found = blocks(&collect(table));
        assert_eq!(found.len(), 1);
        assert!(found[0].6.contains("cannot be read"), "{}", found[0].6);
        assert!(found[0].5.is_empty());
    }

    #[test]
    fn the_path_names_the_indexes() {
        assert!(names_indexes(std::path::Path::new(r"C:\$I30")));
        assert!(names_indexes(std::path::Path::new(r"d:\$i30")));
        assert!(!names_indexes(std::path::Path::new(r"C:\$MFT")));
    }
}
