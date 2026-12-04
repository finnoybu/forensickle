//! Reading files Windows will not let anyone open.
//!
//! The registry hives, and other files the system holds open for itself,
//! cannot be read the ordinary way: every attempt fails with a sharing
//! violation, even for an administrator. They are still on the disk. This
//! reads them from there.
//!
//! How:
//!
//! 1. Open the file for its attributes only. Windows allows that on a
//!    locked file, because it does not conflict with anyone's use of it.
//! 2. Ask the file system where the file's data lies on the volume: a list
//!    of runs, each a starting cluster and a length.
//! 3. Open the volume itself and read those clusters.
//!
//! What this is and is not:
//!
//! - It reads what is on the disk at that moment. Changes Windows is still
//!   holding in memory are not there yet, and the file can change while it
//!   is being read. A hive read this way is as consistent as one copied
//!   from a machine that lost power, which is why a hive's transaction logs
//!   are collected with it.
//! - It never writes, and it needs no driver and no shadow copy.
//! - NTFS only. Files that NTFS has compressed or encrypted, and files small
//!   enough to live inside their own directory record, are refused with a
//!   message saying so, never returned wrong.

use std::io::{self, Read, Seek, SeekFrom};

/// A run of a file's data: `clusters` clusters of the file, starting at
/// file cluster `vcn`, stored on the volume starting at cluster `lcn`.
/// A sparse run has no place on the volume and reads as zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub vcn: u64,
    pub clusters: u64,
    pub lcn: Option<u64>,
}

/// Something that can be read at a byte offset: a volume, or a test's
/// stand-in for one.
pub trait ReadAt {
    /// Fills `buf` from `offset`. Both are whole multiples of the cluster
    /// size, which is what a volume requires.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// A file's bytes, read from where they lie on its volume.
pub struct RawFile<V: ReadAt> {
    volume: V,
    runs: Vec<Run>,
    cluster_size: u64,
    /// The file's length.
    size: u64,
    /// Bytes past this were allocated but never written. What the disk holds
    /// there is whatever was in those clusters before, so they read as zeros.
    valid: u64,
    position: u64,
    /// One cluster-aligned stretch of the volume, and the file offset it
    /// starts at.
    buffer: Vec<u8>,
    buffered_at: u64,
    buffered_len: u64,
}

/// How much of the volume is read at a time.
const BUFFER_BYTES: u64 = 1024 * 1024;

impl<V: ReadAt> RawFile<V> {
    pub fn new(
        volume: V,
        runs: Vec<Run>,
        cluster_size: u64,
        size: u64,
        valid: u64,
    ) -> io::Result<Self> {
        if cluster_size == 0 || !cluster_size.is_power_of_two() {
            return Err(io::Error::other(format!(
                "the volume reports a cluster size of {cluster_size} bytes"
            )));
        }
        let mapped: u64 = runs.iter().map(|r| r.clusters).sum::<u64>() * cluster_size;
        if mapped < size {
            return Err(io::Error::other(format!(
                "the file is {size} bytes but only {mapped} bytes of it are mapped on the volume"
            )));
        }
        Ok(RawFile {
            volume,
            runs,
            cluster_size,
            size,
            valid: valid.min(size),
            position: 0,
            buffer: Vec::new(),
            buffered_at: 0,
            buffered_len: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Moves to the first part of the file that has a place on the volume
    /// and returns how far into the file that is. A change journal is
    /// gigabytes long by its own count, of which only the last stretch is
    /// kept: everything before it was given back to the volume and would
    /// read as zeros.
    pub fn skip_empty_start(&mut self) -> u64 {
        let start = self
            .runs
            .iter()
            .filter(|run| run.lcn.is_some())
            .map(|run| run.vcn * self.cluster_size)
            .min()
            .unwrap_or(self.size)
            .min(self.size)
            .min(self.valid);
        self.position = start;
        start
    }

    /// The run holding file offset `offset`.
    fn run_at(&self, offset: u64) -> Option<Run> {
        let cluster = offset / self.cluster_size;
        self.runs
            .iter()
            .copied()
            .find(|r| cluster >= r.vcn && cluster < r.vcn + r.clusters)
    }

    /// Loads the stretch of the file that starts at the cluster holding
    /// `offset` and runs to the end of its run or of the buffer.
    fn fill(&mut self, offset: u64) -> io::Result<()> {
        let run = self.run_at(offset).ok_or_else(|| {
            io::Error::other(format!("no data is mapped at offset {offset} of the file"))
        })?;
        let start = offset - offset % self.cluster_size;
        let run_end = (run.vcn + run.clusters) * self.cluster_size;
        let want = (run_end - start).min(BUFFER_BYTES.max(self.cluster_size));
        let want = want - want % self.cluster_size;
        self.buffer.clear();
        self.buffer.resize(want as usize, 0);
        if let Some(lcn) = run.lcn {
            let on_volume = lcn * self.cluster_size + (start - run.vcn * self.cluster_size);
            self.volume.read_at(on_volume, &mut self.buffer)?;
        }
        self.buffered_at = start;
        self.buffered_len = want;
        Ok(())
    }
}

impl<V: ReadAt> Read for RawFile<V> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.position >= self.size || out.is_empty() {
            return Ok(0);
        }
        let remaining = (self.size - self.position).min(out.len() as u64) as usize;
        // Past the valid length the disk holds leftovers, not this file.
        if self.position >= self.valid {
            out[..remaining].fill(0);
            self.position += remaining as u64;
            return Ok(remaining);
        }
        let in_buffer = self.position >= self.buffered_at
            && self.position < self.buffered_at + self.buffered_len;
        if !in_buffer {
            self.fill(self.position)?;
        }
        let from = (self.position - self.buffered_at) as usize;
        let available = self.buffered_len as usize - from;
        let until_valid = (self.valid - self.position) as usize;
        let count = remaining.min(available).min(until_valid);
        out[..count].copy_from_slice(&self.buffer[from..from + count]);
        self.position += count as u64;
        Ok(count)
    }
}

/// Moving about costs nothing: the next read simply starts elsewhere. This
/// is what lets a parser that jumps around a file, as a registry or database
/// parser does, work on a locked one.
impl<V: ReadAt> Seek for RawFile<V> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        self.position = target.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek to before the start of the file",
            )
        })?;
        Ok(self.position)
    }
}

/// The runs in a `RETRIEVAL_POINTERS_BUFFER`, the answer Windows gives when
/// asked where a file lies: a count, the first file cluster described, then
/// for each run the file cluster the *next* run starts at and this run's
/// place on the volume (all ones for a sparse run).
///
/// Returns the runs and the file cluster the answer stops at.
pub fn parse_retrieval_pointers(buf: &[u8]) -> io::Result<(Vec<Run>, u64)> {
    let short =
        || io::Error::other("the file system's answer about the file's layout was cut short");
    let word = |at: usize| -> io::Result<u64> {
        let bytes: [u8; 8] = buf
            .get(at..at + 8)
            .ok_or_else(short)?
            .try_into()
            .expect("8 bytes");
        Ok(u64::from_le_bytes(bytes))
    };
    let count = u32::from_le_bytes(buf.get(..4).ok_or_else(short)?.try_into().expect("4 bytes"));
    let mut vcn = word(8)?;
    let mut runs = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let next = word(16 + index * 16)?;
        let lcn = word(24 + index * 16)?;
        if next <= vcn {
            return Err(io::Error::other(
                "the file system described the file's layout out of order",
            ));
        }
        runs.push(Run {
            vcn,
            clusters: next - vcn,
            lcn: (lcn != u64::MAX).then_some(lcn),
        });
        vcn = next;
    }
    Ok((runs, vcn))
}

/// Whether an error from opening a file the ordinary way means "it is
/// there, and locked": the cases reading from the volume is for.
pub fn is_locked(error: &io::Error) -> bool {
    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
    cfg!(windows) && matches!(error.raw_os_error(), Some(32) | Some(33))
}

/// What NTFS says about how much of `path` is initialized, asked two
/// independent ways, as lines of text. For checking the volume read against
/// the file system's own records; nothing is read from the file itself.
#[cfg(windows)]
pub fn probe(path: &std::path::Path) -> io::Result<String> {
    win::probe(path)
}

#[cfg(not(windows))]
pub fn probe(_path: &std::path::Path) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "only implemented for Windows",
    ))
}

/// The sizes NTFS keeps for a file's contents, from its own record: what is
/// allocated, the file's length, and how much of that has been initialized.
/// `Err` says why the record did not give them.
pub fn data_sizes(record: &[u8]) -> Result<(u64, u64, u64), &'static str> {
    let u64_at = |r: &[u8], at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(r.get(at..at + 8)?.try_into().ok()?))
    };
    let (fixed, at) = contents_of(record)?;
    Ok((
        u64_at(&fixed, at + 0x28).ok_or("ran off the record")?,
        u64_at(&fixed, at + 0x30).ok_or("ran off the record")?,
        u64_at(&fixed, at + 0x38).ok_or("ran off the record")?,
    ))
}

/// A file record with its sector ends put right, and where in it the
/// attribute describing the file's contents (the unnamed $DATA, from its
/// first cluster) begins.
fn contents_of(record: &[u8]) -> Result<(Vec<u8>, usize), &'static str> {
    let u64_at = |r: &[u8], at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(r.get(at..at + 8)?.try_into().ok()?))
    };
    match unnamed_data(record)? {
        (_, _, false) => Err("the contents are held inside the record"),
        (fixed, at, true) if u64_at(&fixed, at + 0x10) == Some(0) => Ok((fixed, at)),
        _ => Err("the contents are described in another record (the file is heavily fragmented)"),
    }
}

/// The contents of a file small enough that NTFS keeps them inside its own
/// record instead of in clusters of their own: up to about 700 bytes.
pub fn resident_data(record: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (fixed, at, non_resident) = unnamed_data(record)?;
    if non_resident {
        return Err("the contents are not held inside the record");
    }
    let length = u32::from_le_bytes(
        fixed
            .get(at + 0x10..at + 0x14)
            .ok_or("ran off the record")?
            .try_into()
            .map_err(|_| "ran off the record")?,
    ) as usize;
    let offset = u16::from_le_bytes(
        fixed
            .get(at + 0x14..at + 0x16)
            .ok_or("ran off the record")?
            .try_into()
            .map_err(|_| "ran off the record")?,
    ) as usize;
    fixed
        .get(at + offset..at + offset + length)
        .map(<[u8]>::to_vec)
        .ok_or("the contents run past the record")
}

/// A file record with its sector ends put right, where in it the unnamed
/// $DATA attribute (the first of it, for a non-resident one) begins, and
/// whether its contents lie outside the record.
fn unnamed_data(record: &[u8]) -> Result<(Vec<u8>, usize, bool), &'static str> {
    let u16_at = |at: usize| -> Option<usize> {
        Some(u16::from_le_bytes(record.get(at..at + 2)?.try_into().ok()?) as usize)
    };
    let u32_at = |r: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(r.get(at..at + 4)?.try_into().ok()?))
    };
    let u64_at = |r: &[u8], at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(r.get(at..at + 8)?.try_into().ok()?))
    };
    if record.get(..4) != Some(b"FILE") {
        return Err("not a file record");
    }
    // Put back the two bytes at the end of each sector that NTFS swaps out
    // for a check value, to detect a torn write. Only where the check value
    // is there: Windows gives a record it reads for the agent with the bytes
    // already put back, and putting them back again would write stale bytes
    // over the file's own.
    let mut fixed = record.to_vec();
    let (usa, count) = (
        u16_at(4).ok_or("short record")?,
        u16_at(6).ok_or("short record")?,
    );
    let check = record.get(usa..usa + 2).map(|b| [b[0], b[1]]);
    for sector in 1..count {
        let (from, to) = (usa + sector * 2, sector * 512 - 2);
        if from + 2 > fixed.len() || to + 2 > fixed.len() {
            break;
        }
        if Some([fixed[to], fixed[to + 1]]) != check {
            continue;
        }
        let saved = [fixed[from], fixed[from + 1]];
        fixed[to..to + 2].copy_from_slice(&saved);
    }
    let mut at = u16_at(0x14).ok_or("short record")?;
    let mut listed_elsewhere = false;
    loop {
        let kind = u32_at(&fixed, at).ok_or("ran off the record")?;
        if kind == 0xFFFF_FFFF {
            break;
        }
        let length = u32_at(&fixed, at + 4).ok_or("ran off the record")? as usize;
        if length == 0 {
            return Err("an attribute has no length");
        }
        let non_resident = fixed.get(at + 8).copied() == Some(1);
        let name_length = fixed.get(at + 9).copied().unwrap_or(0);
        listed_elsewhere |= kind == 0x20;
        // The unnamed $DATA attribute: held in the record, or at its first
        // cluster.
        if kind == 0x80
            && name_length == 0
            && (!non_resident || u64_at(&fixed, at + 0x10) == Some(0))
        {
            return Ok((fixed, at, non_resident));
        }
        at += length;
    }
    Err(if listed_elsewhere {
        "the contents are described in another record (the file is heavily fragmented)"
    } else {
        "the record describes no contents"
    })
}

/// Where a file's contents lie on the volume, from its own record: for the
/// files NTFS keeps for itself and lets no one open, which cannot be asked
/// about the ordinary way.
///
/// The record lists runs one after another: a byte giving the sizes of the
/// two numbers that follow, the run's length in clusters, and where it
/// starts relative to the run before (absent for a sparse run).
pub fn data_runs(record: &[u8]) -> Result<Vec<Run>, &'static str> {
    let (fixed, at) = contents_of(record)?;
    let word = |from: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            fixed.get(from..from + 8)?.try_into().ok()?,
        ))
    };
    let length = u32::from_le_bytes(
        fixed
            .get(at + 4..at + 8)
            .ok_or("ran off the record")?
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let last = word(at + 0x18).ok_or("ran off the record")?;
    let start = u16::from_le_bytes(
        fixed
            .get(at + 0x20..at + 0x22)
            .ok_or("ran off the record")?
            .try_into()
            .expect("2 bytes"),
    ) as usize;
    let list = fixed
        .get(at + start..at + length)
        .ok_or("ran off the record")?;
    let mut runs = Vec::new();
    let (mut vcn, mut lcn) = (0u64, 0i64);
    let mut rest = list;
    while let Some((&sizes, after)) = rest.split_first() {
        if sizes == 0 {
            break;
        }
        let (count_size, place_size) = ((sizes & 0x0F) as usize, (sizes >> 4) as usize);
        if count_size == 0 || count_size > 8 || place_size > 8 {
            return Err("the list of where the contents lie is not well formed");
        }
        let numbers = after
            .get(..count_size + place_size)
            .ok_or("the list of where the contents lie is cut short")?;
        let mut clusters = [0u8; 8];
        clusters[..count_size].copy_from_slice(&numbers[..count_size]);
        let clusters = u64::from_le_bytes(clusters);
        let place = (place_size > 0).then(|| {
            let bytes = &numbers[count_size..];
            // Signed: a run may lie before the one it follows.
            let mut wide = if bytes[place_size - 1] & 0x80 != 0 {
                [0xFFu8; 8]
            } else {
                [0u8; 8]
            };
            wide[..place_size].copy_from_slice(bytes);
            i64::from_le_bytes(wide)
        });
        let at_cluster = match place {
            Some(step) => {
                lcn = lcn
                    .checked_add(step)
                    .filter(|l| *l >= 0)
                    .ok_or("a run of the contents lies before the start of the volume")?;
                Some(lcn as u64)
            }
            None => None,
        };
        if clusters == 0 {
            return Err("the list of where the contents lie has an empty run");
        }
        runs.push(Run {
            vcn,
            clusters,
            lcn: at_cluster,
        });
        vcn = vcn
            .checked_add(clusters)
            .ok_or("the list of where the contents lie is not well formed")?;
        rest = &after[count_size + place_size..];
    }
    // The record says which cluster of the file its list ends at. A list
    // that stops short of it continues in another record.
    if vcn != last.wrapping_add(1) {
        return Err("the contents are described in more than one record");
    }
    Ok(runs)
}

/// The record number of a file NTFS keeps for itself at the root of a
/// volume, which Windows lets no one open: `C:\$LogFile` is record 2 of
/// every NTFS volume.
pub fn system_file(path: &std::path::Path) -> Option<u64> {
    let text = path.to_string_lossy();
    let mut parts = text.rsplitn(2, ['\\', '/']);
    let (name, root) = (parts.next()?, parts.next()?);
    let root = root.trim_start_matches(r"\\?\");
    if !(root.len() == 2 && root.ends_with(':')) {
        return None;
    }
    [
        ("$MFT", 0),
        ("$MFTMirr", 1),
        ("$LogFile", 2),
        ("$Volume", 3),
        ("$AttrDef", 4),
        ("$Bitmap", 6),
        ("$Boot", 7),
        ("$BadClus", 8),
        ("$Secure", 9),
        ("$UpCase", 10),
    ]
    .iter()
    .find(|(known, _)| name.eq_ignore_ascii_case(known))
    .map(|(_, number)| *number)
}

/// Opens `path` for reading from its volume.
/// The physical disks a volume lies on, and whether reading from them
/// costs a seek (a spinning disk) or not (a solid-state one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disks {
    /// Windows' numbers for the disks, in order, with none twice. More
    /// than one for a volume that spans disks.
    pub numbers: Vec<u32>,
    /// `None` where the disk does not say.
    pub seeks: Option<bool>,
}

/// The disks the volume `path` is on lies on. `None` where that cannot be
/// learned: not on Windows, or a volume with no disk of its own (a network
/// share, a virtual drive).
#[cfg(windows)]
pub fn disks_under(path: &std::path::Path) -> Option<Disks> {
    win::disks_under(path)
}

#[cfg(not(windows))]
pub fn disks_under(_path: &std::path::Path) -> Option<Disks> {
    None
}

/// Reads the disk numbers out of what Windows gives for a volume's extents:
/// a count, then for each extent the disk's number, where on it the extent
/// starts and how long it is.
pub fn parse_disk_extents(buf: &[u8]) -> Vec<u32> {
    let count = buf
        .get(..4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap())) as usize;
    let mut numbers: Vec<u32> = (0..count.min(1024))
        .filter_map(|index| buf.get(8 + index * 24..12 + index * 24))
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    numbers
}

#[cfg(windows)]
pub fn open(path: &std::path::Path) -> io::Result<Box<dyn Read>> {
    win::open(path).map(|file| Box::new(file) as Box<dyn Read>)
}

/// Opens `path` for reading from its volume, starting where its contents
/// start: a beginning that has no place on the volume is passed over. The
/// second value is how many bytes that was.
#[cfg(windows)]
pub fn open_past_empty_start(path: &std::path::Path) -> io::Result<(Box<dyn Read>, u64)> {
    let mut file = win::open(path)?;
    let skipped = file.skip_empty_start();
    Ok((Box::new(file) as Box<dyn Read>, skipped))
}

#[cfg(not(windows))]
pub fn open_past_empty_start(path: &std::path::Path) -> io::Result<(Box<dyn Read>, u64)> {
    open(path).map(|file| (file, 0))
}

#[cfg(not(windows))]
pub fn open(_path: &std::path::Path) -> io::Result<Box<dyn Read>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reading a locked file from its volume is only implemented for Windows",
    ))
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::io;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_HANDLE_EOF, ERROR_MORE_DATA, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileStandardInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, ReadFile, SetFilePointerEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_ENCRYPTED,
        FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
        FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_RETRIEVAL_POINTERS,
        FSCTL_QUERY_FILE_REGIONS, IOCTL_STORAGE_QUERY_PROPERTY, NTFS_VOLUME_DATA_BUFFER,
        STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use super::{parse_retrieval_pointers, RawFile, ReadAt, Run};

    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    /// `FILE_REGION_USAGE_VALID_NONCACHED_DATA`: the part of a file whose
    /// contents have reached the disk. Only asked by `probe`.
    const VALID_ON_DISK: u32 = 0x2;

    /// A handle closed when dropped.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    fn open_handle(name: &str, access: u32) -> io::Result<Owned> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                SHARE_ALL,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Owned(handle))
    }

    /// The volume a file is on, as a name that opens the volume itself:
    /// `\\?\Volume{...}` with no trailing separator.
    fn volume_of(path: &str) -> io::Result<String> {
        let path = wide(path);
        let mut mount = [0u16; 1024];
        let mut volume = [0u16; 64];
        // SAFETY: both buffers are live locals whose lengths are passed.
        unsafe {
            if GetVolumePathNameW(path.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) == 0 {
                return Err(io::Error::last_os_error());
            }
            if GetVolumeNameForVolumeMountPointW(
                mount.as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(from_wide(&volume).trim_end_matches('\\').to_string())
    }

    /// See `super::disks_under`.
    pub fn disks_under(path: &Path) -> Option<super::Disks> {
        let name = volume_of(&path.to_string_lossy()).ok()?;
        // Asking a volume about itself needs no right to read it.
        let volume = open_handle(&name, 0).ok()?;
        let mut extents = [0u8; 8 + 24 * 64];
        let mut returned = 0u32;
        // SAFETY: the buffers are live locals passed with their sizes.
        let numbers = unsafe {
            if DeviceIoControl(
                volume.0,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                null(),
                0,
                extents.as_mut_ptr().cast(),
                extents.len() as u32,
                &mut returned,
                null_mut(),
            ) == 0
            {
                return None;
            }
            super::parse_disk_extents(&extents[..(returned as usize).min(extents.len())])
        };
        if numbers.is_empty() {
            return None;
        }
        // SAFETY: as above; both structures are plain data.
        let seeks = unsafe {
            let mut query: STORAGE_PROPERTY_QUERY = std::mem::zeroed();
            query.PropertyId = StorageDeviceSeekPenaltyProperty;
            query.QueryType = PropertyStandardQuery;
            let mut answer: DEVICE_SEEK_PENALTY_DESCRIPTOR = std::mem::zeroed();
            let ok = DeviceIoControl(
                volume.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                (&mut answer as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR).cast(),
                std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
                &mut returned,
                null_mut(),
            );
            (ok != 0).then_some(answer.IncursSeekPenalty)
        };
        Some(super::Disks { numbers, seeks })
    }

    struct Volume(Owned);

    /// Where a file read from its volume is read from: the volume, or for a
    /// file small enough to be kept inside its record, that record.
    enum Source {
        Volume(Volume),
        Record(Vec<u8>),
    }

    impl ReadAt for Source {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            match self {
                Source::Volume(volume) => volume.read_at(offset, buf),
                Source::Record(bytes) => {
                    buf.fill(0);
                    let start = (offset as usize).min(bytes.len());
                    let end = (start + buf.len()).min(bytes.len());
                    buf[..end - start].copy_from_slice(&bytes[start..end]);
                    Ok(())
                }
            }
        }
    }

    impl ReadAt for Volume {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let mut done = 0usize;
            // SAFETY: `buf` is a live slice and each read is told how much
            // of it is left.
            unsafe {
                if SetFilePointerEx(self.0 .0, offset as i64, null_mut(), FILE_BEGIN) == 0 {
                    return Err(io::Error::last_os_error());
                }
                while done < buf.len() {
                    let mut read = 0u32;
                    let want = (buf.len() - done).min(u32::MAX as usize) as u32;
                    if ReadFile(
                        self.0 .0,
                        buf[done..].as_mut_ptr(),
                        want,
                        &mut read,
                        null_mut(),
                    ) == 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if read == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the volume ended before the file did",
                        ));
                    }
                    done += read as usize;
                }
            }
            Ok(())
        }
    }

    /// Every run of the file, asked for in as many answers as it takes.
    fn runs_of(file: &Owned) -> io::Result<Vec<Run>> {
        let mut runs = Vec::new();
        let mut from: i64 = 0;
        // Eight-byte words, so the answer is aligned as Windows writes it.
        let mut answer = vec![0u64; 8 * 1024];
        loop {
            let mut returned = 0u32;
            // SAFETY: the input is one live i64 and the output a live buffer,
            // each passed with its size in bytes.
            let (ok, error) = unsafe {
                let ok = DeviceIoControl(
                    file.0,
                    FSCTL_GET_RETRIEVAL_POINTERS,
                    (&from as *const i64).cast(),
                    std::mem::size_of::<i64>() as u32,
                    answer.as_mut_ptr().cast(),
                    std::mem::size_of_val(answer.as_slice()) as u32,
                    &mut returned,
                    null_mut(),
                );
                (ok != 0, GetLastError())
            };
            if !ok && error == ERROR_HANDLE_EOF {
                // Nothing mapped from here on.
                return Ok(runs);
            }
            if !ok && error != ERROR_MORE_DATA {
                return Err(io::Error::from_raw_os_error(error as i32));
            }
            let bytes: Vec<u8> = answer.iter().flat_map(|w| w.to_le_bytes()).collect();
            let (mut batch, stopped_at) = parse_retrieval_pointers(&bytes[..returned as usize])?;
            if batch.is_empty() {
                return Ok(runs);
            }
            runs.append(&mut batch);
            if ok {
                return Ok(runs);
            }
            from = stopped_at as i64;
        }
    }

    /// `FILE_REGION_USAGE_VALID_CACHED_DATA`: the part of a file that has
    /// been written, as Windows holds it in memory.
    const VALID_IN_CACHE: u32 = 0x1;

    /// How much of the file Windows counts as written, from the start.
    /// `None` if it will not say. (Asking for what is valid on disk instead
    /// is refused for a handle that cannot read the file.)
    fn written_length(file: &Owned, size: u64) -> Option<u64> {
        // FILE_REGION_INPUT: offset, length, usage.
        let input: [u64; 3] = [0, size, VALID_IN_CACHE as u64];
        // FILE_REGION_OUTPUT: four 32-bit fields, then one region of
        // offset, length, usage and reserved.
        let mut output = [0u64; 5];
        let mut returned = 0u32;
        // SAFETY: both buffers are live locals passed with their sizes.
        let (ok, error) = unsafe {
            let ok = DeviceIoControl(
                file.0,
                FSCTL_QUERY_FILE_REGIONS,
                input.as_ptr().cast(),
                std::mem::size_of_val(&input) as u32,
                output.as_mut_ptr().cast(),
                std::mem::size_of_val(&output) as u32,
                &mut returned,
                null_mut(),
            );
            (ok != 0, GetLastError())
        };
        // More regions than fit is fine: only the first is wanted.
        if (!ok && error != ERROR_MORE_DATA) || (returned as usize) < std::mem::size_of_val(&output)
        {
            return None;
        }
        // The count of regions returned is the third 32-bit field.
        let regions = output[1] as u32;
        let (offset, length) = (output[2], output[3]);
        if regions == 0 {
            // Nothing has been written at all.
            return Some(0);
        }
        Some(if offset == 0 { length } else { 0 })
    }

    /// The file's own record on the volume, or why it could not be read.
    fn file_record(volume: &Owned, reference: u64) -> Result<Vec<u8>, String> {
        // The answer is a 12-byte header and then the record itself.
        let mut answer = vec![0u64; 1024];
        let mut returned = 0u32;
        // SAFETY: the input is one live u64 and the output a live buffer,
        // each passed with its size in bytes.
        let ok = unsafe {
            DeviceIoControl(
                volume.0,
                FSCTL_GET_NTFS_FILE_RECORD,
                (&reference as *const u64).cast(),
                std::mem::size_of::<u64>() as u32,
                answer.as_mut_ptr().cast(),
                std::mem::size_of_val(answer.as_slice()) as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("not read ({})", io::Error::last_os_error()));
        }
        let bytes: Vec<u8> = answer.iter().flat_map(|w| w.to_le_bytes()).collect();
        let got = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let length = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        // Windows answers with the nearest record in use at or below the one
        // asked for, so check it is this file's.
        if got & 0xFFFF_FFFF_FFFF != reference & 0xFFFF_FFFF_FFFF {
            return Err("Windows returned a different record".into());
        }
        Ok(bytes[12..(12 + length).min(bytes.len())].to_vec())
    }

    /// How much of the file holds its own data on the disk. Past this point
    /// the clusters still hold whatever was there before the file was given
    /// them, and an ordinary read returns zeros.
    ///
    /// Asked two ways and the smaller taken: the initialized size in the
    /// file's record, which is what is on the disk, and what Windows counts
    /// as written, which also covers a file whose record is split up. `None`
    /// if neither answers.
    fn valid_length(file: &Owned, volume: &Owned, reference: u64, size: u64) -> Option<u64> {
        let on_disk = file_record(volume, reference)
            .ok()
            .and_then(|record| super::data_sizes(&record).ok())
            .map(|(_, _, initialized)| initialized);
        match (on_disk, written_length(file, size)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// One FSCTL_QUERY_FILE_REGIONS answer, spelled out.
    fn regions_text(file: &Owned, size: u64, usage: u32) -> String {
        let input: [u64; 3] = [0, size, usage as u64];
        let mut output = [0u64; 5];
        let mut returned = 0u32;
        // SAFETY: both buffers are live locals passed with their sizes.
        let (ok, error) = unsafe {
            let ok = DeviceIoControl(
                file.0,
                FSCTL_QUERY_FILE_REGIONS,
                input.as_ptr().cast(),
                std::mem::size_of_val(&input) as u32,
                output.as_mut_ptr().cast(),
                std::mem::size_of_val(&output) as u32,
                &mut returned,
                null_mut(),
            );
            (ok != 0, GetLastError())
        };
        if !ok && error != ERROR_MORE_DATA {
            return format!("refused, Windows error {error}");
        }
        format!(
            "{} region(s) of {}, first from {} for {} bytes ({returned} bytes answered)",
            output[1] as u32,
            (output[0] >> 32) as u32,
            output[2],
            output[3]
        )
    }

    pub fn probe(path: &Path) -> io::Result<String> {
        let name = path.to_string_lossy();
        let file = open_handle(&name, FILE_READ_ATTRIBUTES)?;
        // SAFETY: each structure is a live local passed with its size.
        let (reference, size) = unsafe {
            let mut basic: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(file.0, &mut basic) == 0 {
                return Err(io::Error::last_os_error());
            }
            (
                ((basic.nFileIndexHigh as u64) << 32) | basic.nFileIndexLow as u64,
                ((basic.nFileSizeHigh as u64) << 32) | basic.nFileSizeLow as u64,
            )
        };
        let volume = open_handle(&volume_of(&name)?, GENERIC_READ)?;
        let record = match file_record(&volume, reference) {
            Ok(record) => match super::data_sizes(&record) {
                Ok((allocated, length, initialized)) => {
                    format!("allocated {allocated}, length {length}, initialized {initialized}")
                }
                Err(why) => why.to_string(),
            },
            Err(why) => why,
        };
        Ok([
            format!("file size:                     {size}"),
            format!(
                "valid on disk, per regions:    {}",
                regions_text(&file, size, VALID_ON_DISK)
            ),
            format!(
                "valid in cache, per regions:   {}",
                regions_text(&file, size, VALID_IN_CACHE)
            ),
            format!("file record:                   {record}"),
            format!(
                "what the volume read uses:     {:?}",
                valid_length(&file, &volume, reference, size)
            ),
        ]
        .join("\n"))
    }

    fn cluster_size(volume: &Owned) -> io::Result<u64> {
        // SAFETY: `data` is a live local passed with its size.
        unsafe {
            let mut data: NTFS_VOLUME_DATA_BUFFER = std::mem::zeroed();
            let mut returned = 0u32;
            if DeviceIoControl(
                volume.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                null(),
                0,
                (&mut data as *mut NTFS_VOLUME_DATA_BUFFER).cast(),
                std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &mut returned,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "the file is not on an NTFS volume ({})",
                        io::Error::last_os_error()
                    ),
                ));
            }
            Ok(data.BytesPerCluster as u64)
        }
    }

    /// One of the files NTFS keeps for itself, which cannot be opened even
    /// for its attributes: where it lies is read from its own record,
    /// which the volume gives by number.
    fn open_system(name: &str, number: u64) -> io::Result<RawFile<Source>> {
        let volume = open_handle(&volume_of(name)?, GENERIC_READ)?;
        let record = file_record(&volume, number).map_err(io::Error::other)?;
        let (_, size, initialized) = super::data_sizes(&record).map_err(io::Error::other)?;
        let runs = super::data_runs(&record).map_err(io::Error::other)?;
        let cluster_size = cluster_size(&volume)?;
        RawFile::new(
            Source::Volume(Volume(volume)),
            runs,
            cluster_size,
            size,
            initialized,
        )
    }

    pub fn open(path: &Path) -> io::Result<RawFile<impl ReadAt>> {
        let name = path.to_string_lossy();
        let file = match open_handle(&name, FILE_READ_ATTRIBUTES) {
            Ok(file) => file,
            Err(refused) => {
                return match super::system_file(path) {
                    Some(number) => open_system(&name, number).map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!("{refused}; and by its record on the volume: {e}"),
                        )
                    }),
                    None => Err(refused),
                }
            }
        };

        // SAFETY: each structure is a live local passed with its size.
        let (attributes, size, reference) = unsafe {
            let mut basic: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(file.0, &mut basic) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut standard: FILE_STANDARD_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(
                file.0,
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            (
                basic.dwFileAttributes,
                standard.EndOfFile.max(0) as u64,
                ((basic.nFileIndexHigh as u64) << 32) | basic.nFileIndexLow as u64,
            )
        };
        if attributes & FILE_ATTRIBUTE_COMPRESSED != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the file is compressed by NTFS, which reading from the volume does not undo yet",
            ));
        }
        if attributes & FILE_ATTRIBUTE_ENCRYPTED != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the file is encrypted by NTFS and cannot be read from the volume",
            ));
        }

        let runs = runs_of(&file)?;
        let volume = open_handle(&volume_of(&name)?, GENERIC_READ)?;
        if runs.is_empty() && size > 0 {
            // Small enough that NTFS keeps the contents inside the file's own
            // record: they are read from there.
            let record = file_record(&volume, reference).map_err(io::Error::other)?;
            let bytes = super::resident_data(&record).map_err(io::Error::other)?;
            if bytes.len() as u64 != size {
                return Err(io::Error::other(format!(
                    "the file is {size} bytes but its record holds {} bytes of it",
                    bytes.len()
                )));
            }
            let cluster = size.next_power_of_two().max(512);
            let whole = vec![super::Run {
                vcn: 0,
                clusters: 1,
                lcn: Some(0),
            }];
            return RawFile::new(Source::Record(bytes), whole, cluster, size, size);
        }

        let cluster_size = cluster_size(&volume)?;

        let valid = valid_length(&file, &volume, reference, size).unwrap_or(size);
        RawFile::new(
            Source::Volume(Volume(volume)),
            runs,
            cluster_size,
            size,
            valid,
        )
    }

    #[cfg(all(test, windows))]
    mod tests {
        use std::io::Read;
        use std::path::Path;

        /// A file anyone can open, read both ways: the bytes must be the same.
        #[test]
        fn the_drive_windows_is_on_lies_on_a_disk() {
            let root = std::env::var("SystemRoot").unwrap();
            let disks = super::super::disks_under(Path::new(&root)).unwrap();
            assert!(!disks.numbers.is_empty());
        }

        #[test]
        fn an_ordinary_file_reads_the_same_from_the_volume() {
            if crate::privilege::is_elevated() != Some(true) {
                eprintln!("not elevated: a volume cannot be opened, skipping");
                return;
            }
            let root = std::env::var("SystemRoot").unwrap();
            let path = Path::new(&root).join("System32").join("ntdll.dll");
            let expected = std::fs::read(&path).unwrap();
            let mut raw = Vec::new();
            super::open(&path).unwrap().read_to_end(&mut raw).unwrap();
            assert_eq!(raw.len(), expected.len());
            assert!(raw == expected, "the bytes read from the volume differ");
        }

        /// A file of a few bytes, which NTFS keeps inside its own record,
        /// reads the same from the volume. An empty one reads as nothing.
        #[test]
        fn a_small_file_kept_in_its_record_reads_the_same_from_the_volume() {
            if crate::privilege::is_elevated() != Some(true) {
                eprintln!("not elevated: a volume cannot be opened, skipping");
                return;
            }
            let dir =
                std::env::temp_dir().join(format!("forensickle-small-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            for (name, contents) in [
                ("small.txt", &b"127.0.0.1 localhost\r\n"[..]),
                ("empty.txt", &b""[..]),
                ("odd.bin", &[0xA5u8; 333][..]),
            ] {
                let path = dir.join(name);
                std::fs::write(&path, contents).unwrap();
                let mut raw = Vec::new();
                super::open(&path)
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
                    .read_to_end(&mut raw)
                    .unwrap();
                assert_eq!(raw, contents, "{name}");
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// The SYSTEM hive cannot be opened; it can be read from the volume,
        /// and what comes back is a registry hive.
        #[test]
        fn the_system_hive_can_be_read_although_it_is_locked() {
            if crate::privilege::is_elevated() != Some(true) {
                eprintln!("not elevated: a volume cannot be opened, skipping");
                return;
            }
            let root = std::env::var("SystemRoot").unwrap();
            let path = Path::new(&root)
                .join("System32")
                .join("config")
                .join("SYSTEM");
            let refused = std::fs::File::open(&path).unwrap_err();
            assert!(
                super::super::is_locked(&refused),
                "expected a sharing violation: {refused}"
            );
            let mut raw = Vec::new();
            super::open(&path).unwrap().read_to_end(&mut raw).unwrap();
            assert!(raw.len() > 4096);
            assert_eq!(&raw[..4], b"regf", "a hive starts with its signature");
        }

        /// A hive file is larger than what the registry has written to it.
        /// The clusters past that point still hold what other files left
        /// there, and none of it may reach the package: an ordinary read
        /// returns zeros.
        #[test]
        fn nothing_past_what_a_hive_has_written_is_read_from_the_disk() {
            if crate::privilege::is_elevated() != Some(true) {
                eprintln!("not elevated: a volume cannot be opened, skipping");
                return;
            }
            let root = std::env::var("SystemRoot").unwrap();
            for name in ["SAM", "SECURITY", "SYSTEM"] {
                let path = Path::new(&root).join("System32").join("config").join(name);
                let mut raw = Vec::new();
                super::open(&path).unwrap().read_to_end(&mut raw).unwrap();
                // What the hive's own header says it holds.
                let held = 4096 + u32::from_le_bytes(raw[0x28..0x2C].try_into().unwrap()) as usize;
                assert!(held <= raw.len(), "{name}: the hive is cut short");
                // The registry may have written bins the header does not
                // count yet, so the tail is checked from where they stop.
                let mut end = held;
                while raw.len() >= end + 12 && &raw[end..end + 4] == b"hbin" {
                    let bin = u32::from_le_bytes(raw[end + 8..end + 12].try_into().unwrap());
                    if bin == 0 || bin % 4096 != 0 {
                        break;
                    }
                    end += bin as usize;
                }
                let stray = raw[end.min(raw.len())..]
                    .iter()
                    .filter(|&&b| b != 0)
                    .count();
                assert_eq!(
                    stray, 0,
                    "{name}: {stray} bytes of other files' data after the hive"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file record with one attribute before the unnamed $DATA, and the
    /// sector-end bytes swapped out as NTFS stores them.
    #[test]
    fn the_disks_under_a_volume_are_read_from_its_extents() {
        let extent = |disk: u32| {
            let mut bytes = disk.to_le_bytes().to_vec();
            bytes.extend([0u8; 20]);
            bytes
        };
        // A volume on disk 2, and one spanning disks 3 and 1 with two
        // stretches on disk 3.
        let mut one = vec![1, 0, 0, 0, 0, 0, 0, 0];
        one.extend(extent(2));
        assert_eq!(parse_disk_extents(&one), [2]);
        let mut spanning = vec![3, 0, 0, 0, 0, 0, 0, 0];
        spanning.extend([extent(3), extent(1), extent(3)].concat());
        assert_eq!(parse_disk_extents(&spanning), [1, 3]);
        // Cut short, or saying more than it holds: what is there, no panic.
        assert_eq!(parse_disk_extents(&spanning[..20]), [3]);
        assert!(parse_disk_extents(&[]).is_empty());
    }

    #[test]
    fn a_file_record_gives_the_initialized_size() {
        let mut record = vec![0u8; 1024];
        record[..4].copy_from_slice(b"FILE");
        record[4..6].copy_from_slice(&0x30u16.to_le_bytes()); // update sequence at 0x30
        record[6..8].copy_from_slice(&3u16.to_le_bytes()); // its number, then two sectors
        record[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        // $STANDARD_INFORMATION, 0x1A0 long, so $DATA's sizes straddle the
        // end of the first sector (0x1FE).
        record[0x38..0x3C].copy_from_slice(&0x10u32.to_le_bytes());
        record[0x3C..0x40].copy_from_slice(&0x1A0u32.to_le_bytes());
        let data = 0x38 + 0x1A0; // 0x1D8: allocated at 0x200, so length field ends past 0x1FE
        record[data..data + 4].copy_from_slice(&0x80u32.to_le_bytes());
        record[data + 4..data + 8].copy_from_slice(&0x48u32.to_le_bytes());
        record[data + 8] = 1;
        record[data + 0x28..data + 0x30].copy_from_slice(&131_072u64.to_le_bytes());
        record[data + 0x30..data + 0x38].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        record[data + 0x38..data + 0x40].copy_from_slice(&110_592u64.to_le_bytes());
        record[data + 0x48..data + 0x4C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // Swap out the last two bytes of each sector.
        for sector in 1..3usize {
            let (save, end) = (0x30 + sector * 2, sector * 512 - 2);
            let real = [record[end], record[end + 1]];
            record[save..save + 2].copy_from_slice(&real);
            record[end..end + 2].copy_from_slice(&[0xAB, 0xCD]);
        }
        record[0x30..0x32].copy_from_slice(&[0xAB, 0xCD]);
        assert_eq!(
            data_sizes(&record),
            Ok((131_072, 0x1122_3344_5566_7788, 110_592))
        );
        assert_eq!(data_sizes(b"BAAD"), Err("not a file record"));
    }

    #[test]
    fn a_small_files_contents_are_read_from_inside_its_record() {
        let mut record = vec![0u8; 1024];
        record[..4].copy_from_slice(b"FILE");
        record[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        record[6..8].copy_from_slice(&3u16.to_le_bytes());
        record[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        // A named stream first, which is not the file's contents.
        record[0x38..0x3C].copy_from_slice(&0x80u32.to_le_bytes());
        record[0x3C..0x40].copy_from_slice(&0x188u32.to_le_bytes());
        record[0x38 + 9] = 2;
        // Then the unnamed $DATA, held in the record, straddling the end of
        // the first sector so the swapped-out bytes must be put back.
        let data = 0x1C0;
        let contents: Vec<u8> = (0..100u8).collect();
        record[data..data + 4].copy_from_slice(&0x80u32.to_le_bytes());
        record[data + 4..data + 8].copy_from_slice(&0x80u32.to_le_bytes());
        record[data + 0x10..data + 0x14].copy_from_slice(&100u32.to_le_bytes());
        record[data + 0x14..data + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        record[data + 0x18..data + 0x18 + 100].copy_from_slice(&contents);
        record[data + 0x80..data + 0x84].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        for sector in 1..3usize {
            let (save, end) = (0x30 + sector * 2, sector * 512 - 2);
            let real = [record[end], record[end + 1]];
            record[save..save + 2].copy_from_slice(&real);
            record[end..end + 2].copy_from_slice(&[0xAB, 0xCD]);
        }
        record[0x30..0x32].copy_from_slice(&[0xAB, 0xCD]);
        assert_eq!(resident_data(&record).unwrap(), contents);
        // As Windows gives a record it reads: the bytes already put back,
        // which must not be put back again over the contents.
        let mut given = record.clone();
        for sector in 1..3usize {
            let (save, end) = (0x30 + sector * 2, sector * 512 - 2);
            let real = [given[save], given[save + 1]];
            given[end..end + 2].copy_from_slice(&real);
            given[save..save + 2].copy_from_slice(&[0, 0]);
        }
        assert_eq!(resident_data(&given).unwrap(), contents);
        assert_eq!(
            data_sizes(&record),
            Err("the contents are held inside the record")
        );
        // Contents said to run past the record are refused, never a panic.
        let mut long = record.clone();
        long[data + 0x10..data + 0x14].copy_from_slice(&5000u32.to_le_bytes());
        assert_eq!(
            resident_data(&long),
            Err("the contents run past the record")
        );
        assert_eq!(resident_data(b"BAAD"), Err("not a file record"));
    }

    /// A record whose contents are in three runs: one forward, one sparse,
    /// one that lies before the first.
    fn record_with_runs(list: &[u8], last_vcn: u64) -> Vec<u8> {
        let mut record = vec![0u8; 1024];
        record[..4].copy_from_slice(b"FILE");
        record[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        record[6..8].copy_from_slice(&1u16.to_le_bytes());
        record[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        let data = 0x38;
        let length = (0x40 + list.len() + 7) & !7;
        record[data..data + 4].copy_from_slice(&0x80u32.to_le_bytes());
        record[data + 4..data + 8].copy_from_slice(&(length as u32).to_le_bytes());
        record[data + 8] = 1;
        record[data + 0x18..data + 0x20].copy_from_slice(&last_vcn.to_le_bytes());
        record[data + 0x20..data + 0x22].copy_from_slice(&0x40u16.to_le_bytes());
        record[data + 0x28..data + 0x30].copy_from_slice(&((last_vcn + 1) * 4096).to_le_bytes());
        record[data + 0x30..data + 0x38].copy_from_slice(&((last_vcn + 1) * 4096).to_le_bytes());
        record[data + 0x38..data + 0x40].copy_from_slice(&((last_vcn + 1) * 4096).to_le_bytes());
        record[data + 0x40..data + 0x40 + list.len()].copy_from_slice(list);
        record[data + length..data + length + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        record
    }

    #[test]
    fn a_file_record_says_where_the_contents_lie() {
        // 0x4000 clusters at 0x0C0000; 16 sparse; 32 at 0x0C0000 - 0x100.
        let list = [
            0x32, 0x00, 0x40, 0x00, 0x00, 0x0C, // length 2 bytes, place 3 bytes
            0x01, 0x10, // length only: sparse
            0x21, 0x20, 0x00, 0xFF, // place -0x100
            0x00,
        ];
        let record = record_with_runs(&list, 0x4000 + 16 + 32 - 1);
        assert_eq!(
            data_runs(&record),
            Ok(vec![
                Run {
                    vcn: 0,
                    clusters: 0x4000,
                    lcn: Some(0x0C_0000)
                },
                Run {
                    vcn: 0x4000,
                    clusters: 16,
                    lcn: None
                },
                Run {
                    vcn: 0x4010,
                    clusters: 32,
                    lcn: Some(0x0C_0000 - 0x100)
                },
            ])
        );
        // A list that stops before the file does continues elsewhere.
        assert_eq!(
            data_runs(&record_with_runs(&list, 0x8000)),
            Err("the contents are described in more than one record")
        );
        // A run before the start of the volume, and a list cut short.
        assert!(data_runs(&record_with_runs(&[0x11, 0x08, 0x80, 0x00], 7)).is_err());
        assert!(data_runs(&record_with_runs(&[0x38, 0x01], 0)).is_err());
        assert_eq!(data_runs(b"BAAD"), Err("not a file record"));
    }

    #[test]
    fn the_files_ntfs_keeps_for_itself_are_known_by_number() {
        use std::path::Path;
        assert_eq!(system_file(Path::new(r"C:\$LogFile")), Some(2));
        assert_eq!(system_file(Path::new(r"d:\$mft")), Some(0));
        assert_eq!(system_file(Path::new(r"\\?\E:\$Boot")), Some(7));
        assert_eq!(system_file(Path::new(r"C:\Users\$LogFile")), None);
        assert_eq!(system_file(Path::new(r"C:\$Extend\$UsnJrnl")), None);
        assert_eq!(system_file(Path::new(r"C:\pagefile.sys")), None);
    }

    const CLUSTER: u64 = 4096;

    /// A volume whose every byte says where it is, so a read can be checked
    /// against the place it should have come from.
    struct Patterned {
        reads: Vec<(u64, usize)>,
    }

    fn byte_at(offset: u64) -> u8 {
        ((offset / CLUSTER) as u8).wrapping_mul(31) ^ (offset % 251) as u8
    }

    impl ReadAt for Patterned {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            assert_eq!(offset % CLUSTER, 0, "volume reads must start on a cluster");
            assert_eq!(buf.len() as u64 % CLUSTER, 0, "and be whole clusters long");
            self.reads.push((offset, buf.len()));
            for (i, b) in buf.iter_mut().enumerate() {
                *b = byte_at(offset + i as u64);
            }
            Ok(())
        }
    }

    fn volume() -> Patterned {
        Patterned { reads: Vec::new() }
    }

    fn read_all(mut file: RawFile<Patterned>, step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; step];
        loop {
            let n = file.read(&mut buf).unwrap();
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn a_fragmented_file_is_read_from_each_run_in_order() {
        // Three clusters at volume cluster 100, then two at cluster 7.
        let runs = vec![
            Run {
                vcn: 0,
                clusters: 3,
                lcn: Some(100),
            },
            Run {
                vcn: 3,
                clusters: 2,
                lcn: Some(7),
            },
        ];
        let size = 4 * CLUSTER + 123; // ends partway through the last cluster
        for step in [1usize, 7, 4096, 5000, 1 << 20] {
            let file = RawFile::new(volume(), runs.clone(), CLUSTER, size, size).unwrap();
            let data = read_all(file, step);
            assert_eq!(data.len() as u64, size, "step {step}");
            for (i, b) in data.iter().enumerate() {
                let i = i as u64;
                let on_volume = if i < 3 * CLUSTER {
                    100 * CLUSTER + i
                } else {
                    7 * CLUSTER + (i - 3 * CLUSTER)
                };
                assert_eq!(*b, byte_at(on_volume), "byte {i} with step {step}");
            }
        }
    }

    #[test]
    fn sparse_runs_and_unwritten_tails_read_as_zeros() {
        let runs = vec![
            Run {
                vcn: 0,
                clusters: 1,
                lcn: Some(50),
            },
            Run {
                vcn: 1,
                clusters: 2,
                lcn: None,
            },
            Run {
                vcn: 3,
                clusters: 2,
                lcn: Some(60),
            },
        ];
        // Five clusters long, but only the first three and a half were written.
        let valid = 3 * CLUSTER + CLUSTER / 2;
        let file = RawFile::new(volume(), runs, CLUSTER, 5 * CLUSTER, valid).unwrap();
        let data = read_all(file, 1000);
        assert_eq!(data.len() as u64, 5 * CLUSTER);
        assert_eq!(data[0], byte_at(50 * CLUSTER));
        assert!(
            data[CLUSTER as usize..3 * CLUSTER as usize]
                .iter()
                .all(|b| *b == 0),
            "sparse"
        );
        assert_eq!(data[3 * CLUSTER as usize], byte_at(60 * CLUSTER));
        assert!(
            data[valid as usize..].iter().all(|b| *b == 0),
            "what lies past the valid length is not this file's"
        );
    }

    #[test]
    fn a_start_with_no_place_on_the_volume_is_passed_over() {
        // Three clusters given back, then two that are kept.
        let runs = vec![
            Run {
                vcn: 0,
                clusters: 3,
                lcn: None,
            },
            Run {
                vcn: 3,
                clusters: 2,
                lcn: Some(10),
            },
        ];
        let size = 5 * CLUSTER - 100;
        let mut file = RawFile::new(volume(), runs, CLUSTER, size, size).unwrap();
        assert_eq!(file.skip_empty_start(), 3 * CLUSTER);
        let read = read_all(file, 700);
        assert_eq!(read.len() as u64, 2 * CLUSTER - 100);
        assert_eq!(read[0], byte_at(10 * CLUSTER));

        // A file with nothing given back starts at its start.
        let runs = vec![Run {
            vcn: 0,
            clusters: 2,
            lcn: Some(4),
        }];
        let mut file = RawFile::new(volume(), runs, CLUSTER, 2 * CLUSTER, 2 * CLUSTER).unwrap();
        assert_eq!(file.skip_empty_start(), 0);

        // One with nothing kept at all has nothing to read.
        let runs = vec![Run {
            vcn: 0,
            clusters: 2,
            lcn: None,
        }];
        let mut file = RawFile::new(volume(), runs, CLUSTER, 2 * CLUSTER, 2 * CLUSTER).unwrap();
        assert_eq!(file.skip_empty_start(), 2 * CLUSTER);
        assert!(read_all(file, 700).is_empty());
    }

    #[test]
    fn large_runs_are_read_a_stretch_at_a_time_and_nothing_past_the_file() {
        let clusters = 1000; // about 4 MB
        let runs = vec![Run {
            vcn: 0,
            clusters,
            lcn: Some(10),
        }];
        let size = clusters * CLUSTER - 1;
        let mut file = RawFile::new(volume(), runs, CLUSTER, size, size).unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).unwrap();
        assert_eq!(out.len() as u64, size);
        assert!(
            file.volume.reads.len() >= 4,
            "read in stretches, not at once"
        );
        let end = file
            .volume
            .reads
            .iter()
            .map(|(o, l)| o + *l as u64)
            .max()
            .unwrap();
        assert!(
            end <= (10 + clusters) * CLUSTER,
            "never past the file's last cluster"
        );
    }

    #[test]
    fn a_parser_can_jump_around_the_file() {
        let runs = vec![
            Run {
                vcn: 0,
                clusters: 3,
                lcn: Some(100),
            },
            Run {
                vcn: 3,
                clusters: 2,
                lcn: Some(7),
            },
        ];
        let size = 5 * CLUSTER;
        let mut file = RawFile::new(volume(), runs, CLUSTER, size, size).unwrap();
        let mut four = [0u8; 4];
        file.seek(SeekFrom::Start(3 * CLUSTER + 10)).unwrap();
        file.read_exact(&mut four).unwrap();
        assert_eq!(four[0], byte_at(7 * CLUSTER + 10));
        file.seek(SeekFrom::Start(5)).unwrap();
        file.read_exact(&mut four).unwrap();
        assert_eq!(four[0], byte_at(100 * CLUSTER + 5));
        assert_eq!(file.seek(SeekFrom::End(-1)).unwrap(), size - 1);
        assert_eq!(file.read(&mut four).unwrap(), 1);
        assert_eq!(file.read(&mut four).unwrap(), 0, "at the end");
        assert!(file.seek(SeekFrom::Current(-(size as i64) - 1)).is_err());
    }

    #[test]
    fn a_layout_that_does_not_cover_the_file_is_refused() {
        let runs = vec![Run {
            vcn: 0,
            clusters: 1,
            lcn: Some(5),
        }];
        assert!(RawFile::new(volume(), runs.clone(), CLUSTER, 2 * CLUSTER, 2 * CLUSTER).is_err());
        assert!(RawFile::new(volume(), runs, 0, 10, 10).is_err());
        let empty = RawFile::new(volume(), Vec::new(), CLUSTER, 0, 0).unwrap();
        assert!(empty.is_empty());
        assert!(read_all(empty, 10).is_empty());
    }

    #[test]
    fn reads_the_layout_windows_describes() {
        // Two runs starting at file cluster 0: three clusters at 100, then a
        // sparse run of two.
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&[0; 4]); // padding
        buf.extend_from_slice(&0u64.to_le_bytes()); // first file cluster
        buf.extend_from_slice(&3u64.to_le_bytes()); // next run starts at 3
        buf.extend_from_slice(&100u64.to_le_bytes());
        buf.extend_from_slice(&5u64.to_le_bytes()); // file ends at cluster 5
        buf.extend_from_slice(&u64::MAX.to_le_bytes()); // sparse
        let (runs, stopped_at) = parse_retrieval_pointers(&buf).unwrap();
        assert_eq!(
            runs,
            vec![
                Run {
                    vcn: 0,
                    clusters: 3,
                    lcn: Some(100)
                },
                Run {
                    vcn: 3,
                    clusters: 2,
                    lcn: None
                },
            ]
        );
        assert_eq!(stopped_at, 5);
        assert!(parse_retrieval_pointers(&buf[..20]).is_err(), "cut short");
        assert!(parse_retrieval_pointers(&[]).is_err());
    }
}
