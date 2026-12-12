//! Files whose contents a cloud service holds, not the disk.
//!
//! OneDrive's Files On-Demand, and the same in Google Drive, Dropbox,
//! iCloud and others, leave in a folder a placeholder for each file that
//! looks like any other: its name, size and times are there, its contents
//! are not. Reading one has Windows fetch the contents from the service
//! there and then. For an examination that would change the machine (the
//! file is downloaded and kept, and the service records that it was), could
//! wait on the network without end, and would give the hash of whatever
//! arrived and not of anything that was on the disk.
//!
//! So the agent never reads such a file. It asks for a file's attributes
//! from its directory entry first, which does not open the file, and a file
//! marked as held elsewhere is described from that entry (its size and
//! times) and said not to have been read, and why.
//!
//! Windows marks such a file with one of three attributes: offline (the
//! older mark, also used by storage that moves files to tape), recall on
//! open, or recall on data access (what Files On-Demand uses).

use std::fs::File;
use std::io;
use std::path::Path;

/// Why a file was not read, as the agent says it.
pub const NOT_READ: &str = "its contents are held by a cloud service and are not on this disk; \
     it was not read, since reading it would have the service download it";

const OFFLINE: u32 = 0x0000_1000;
const RECALL_ON_OPEN: u32 = 0x0004_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Whether attributes say the contents are held elsewhere.
pub fn held_elsewhere(attributes: u32) -> bool {
    attributes & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

/// Whether the file at `path` is a placeholder whose contents a cloud
/// service holds. Found without opening it. False where it cannot be told
/// (no file there, or a system that has no such mark).
pub fn is_cloud_only(path: &Path) -> bool {
    imp::attributes(path).is_some_and(held_elsewhere)
}

/// The error a refused file is opened with.
#[derive(Debug)]
pub struct CloudOnly;

impl std::fmt::Display for CloudOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(NOT_READ)
    }
}

impl std::error::Error for CloudOnly {}

/// Whether an error is the refusal to read a cloud-only file.
pub fn refused(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<CloudOnly>())
}

/// Opens a file for reading, unless its contents are held by a cloud
/// service: that is refused, with `CloudOnly` as the error.
pub fn open(path: &Path) -> io::Result<File> {
    if is_cloud_only(path) {
        return Err(io::Error::other(CloudOnly));
    }
    // Without its last-access time being set by the reading.
    crate::last_access::open(path)
}

/// What a directory entry says of a file, read without opening it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub size: u64,
    pub created: Option<i64>,
    pub accessed: Option<i64>,
    pub modified: Option<i64>,
}

/// The size and times of the file at `path`, from its directory entry.
/// `None` where it cannot be read.
pub fn entry(path: &Path) -> Option<Entry> {
    imp::entry(path)
}

#[cfg(windows)]
use win as imp;

/// Whether `path` is on a volume of this machine's own, and not one
/// another machine serves (a network share). Asked of the nearest folder
/// above it that exists, so a file that is gone can still be placed.
/// `None` where it cannot be told; on Windows the drive letters say.
pub fn on_a_local_volume(path: &Path) -> Option<bool> {
    imp::on_a_local_volume(path)
}

#[cfg(target_os = "macos")]
mod imp {
    use std::os::macos::fs::MetadataExt;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    /// macOS marks a file whose contents iCloud or another file provider
    /// holds as "dataless". Reading one has the system fetch it.
    const SF_DATALESS: u32 = 0x4000_0000;

    /// In the terms of the Windows attributes, so one test serves both.
    pub fn attributes(path: &Path) -> Option<u32> {
        let flags = std::fs::symlink_metadata(path).ok()?.st_flags();
        Some(if flags & SF_DATALESS != 0 {
            super::RECALL_ON_DATA_ACCESS
        } else {
            0
        })
    }

    pub fn entry(path: &Path) -> Option<super::Entry> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        Some(super::Entry {
            size: metadata.len(),
            created: metadata.created().ok().map(crate::time::epoch_ms),
            accessed: metadata.accessed().ok().map(crate::time::epoch_ms),
            modified: metadata.modified().ok().map(crate::time::epoch_ms),
        })
    }

    pub fn on_a_local_volume(path: &Path) -> Option<bool> {
        let there = path.ancestors().find(|p| p.symlink_metadata().is_ok())?;
        let name = std::ffi::CString::new(there.as_os_str().as_bytes()).ok()?;
        // SAFETY: `name` is a live C string and `stat` a live local of the
        // type the call fills in.
        let flags = unsafe {
            let mut stat: libc::statfs = std::mem::zeroed();
            if libc::statfs(name.as_ptr(), &mut stat) != 0 {
                return None;
            }
            stat.f_flags
        };
        Some(flags & libc::MNT_LOCAL as u32 != 0)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use std::path::Path;

    pub fn attributes(_path: &Path) -> Option<u32> {
        None
    }

    pub fn entry(_path: &Path) -> Option<super::Entry> {
        None
    }

    pub fn on_a_local_volume(_path: &Path) -> Option<bool> {
        None
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::path::Path;

    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesExW, GetFileAttributesW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
    };

    /// The path as Windows takes it, ending in a NUL. A long path on a
    /// drive is given the prefix that lifts the length limit, so that it is
    /// never wrongly found to be nothing.
    fn wide(path: &Path) -> Vec<u16> {
        let text = path.to_string_lossy();
        let long =
            text.len() >= 248 && text.as_bytes().get(1) == Some(&b':') && !text.starts_with(r"\\");
        let text = if long {
            format!(r"\\?\{text}")
        } else {
            text.into_owned()
        };
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn attributes(path: &Path) -> Option<u32> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
        (attributes != u32::MAX).then_some(attributes)
    }

    fn time(t: FILETIME) -> Option<i64> {
        let ticks = (i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime);
        (ticks > 0).then(|| ticks / 10_000 - 11_644_473_600_000)
    }

    /// The drive letters say which drives are this machine's own (see
    /// `enrich`), so nothing is told here.
    pub fn on_a_local_volume(_path: &Path) -> Option<bool> {
        None
    }

    pub fn entry(path: &Path) -> Option<super::Entry> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and outlives the call; `data` is
        // a live local of the type the information level fills.
        unsafe {
            let mut data: WIN32_FILE_ATTRIBUTE_DATA = std::mem::zeroed();
            if GetFileAttributesExW(
                name.as_ptr(),
                GetFileExInfoStandard,
                (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast(),
            ) == 0
            {
                return None;
            }
            Some(super::Entry {
                size: (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow),
                created: time(data.ftCreationTime),
                accessed: time(data.ftLastAccessTime),
                modified: time(data.ftLastWriteTime),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn a_file_on_this_disk_is_local_and_not_held_elsewhere() {
        let path = std::env::temp_dir().join(format!("forensickle-local-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let gone = path.with_extension("gone");
        assert_eq!(super::on_a_local_volume(&path), Some(true));
        // Placed by the folder it would be in.
        assert_eq!(super::on_a_local_volume(&gone), Some(true));
        assert!(!super::is_cloud_only(&path));
        assert_eq!(super::entry(&path).map(|e| e.size), Some(3));
        std::fs::remove_file(&path).unwrap();
    }

    use super::*;

    #[test]
    fn the_three_marks_of_contents_held_elsewhere_are_known() {
        assert!(held_elsewhere(0x0040_0000 | 0x20));
        assert!(held_elsewhere(0x0004_0000));
        assert!(held_elsewhere(0x0000_1000));
        // Archive, read-only, hidden, a reparse point, sparse, pinned: still
        // on the disk.
        assert!(!held_elsewhere(
            0x20 | 0x01 | 0x02 | 0x400 | 0x200 | 0x0008_0000
        ));
    }

    #[test]
    fn a_refusal_is_told_from_any_other_error() {
        let refusal = io::Error::other(CloudOnly);
        assert!(refused(&refusal));
        assert!(refusal.to_string().contains("not read"));
        assert!(!refused(&io::Error::new(io::ErrorKind::NotFound, "gone")));
        assert!(!refused(&io::Error::other("something else")));
    }

    #[test]
    fn an_ordinary_file_is_opened_as_ever() {
        let path = std::env::temp_dir().join(format!("forensickle-cloud-{}", std::process::id()));
        std::fs::write(&path, b"on the disk").unwrap();
        assert!(!is_cloud_only(&path));
        assert!(open(&path).is_ok());
        std::fs::remove_file(&path).unwrap();
        assert!(open(&path).is_err());
    }
}
