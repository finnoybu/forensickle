//! Room on the drive a package is written to.
//!
//! A collection writes to one folder: the package, and while it runs the
//! working copy of any source too large to hold in memory. On a drive that
//! is nearly full that could use up the last of its room, and a full
//! drive, the system's above all, harms the machine being examined. So
//! nothing here is written past a reserve: what would cross it is stopped,
//! and said.
//!
//! Lanes of a collection write side by side and none knows what the others
//! are about to write, so the room is looked at again as the writing goes,
//! not only before it starts.

use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// What is always left free on the drive written to.
pub const RESERVE: u64 = 1024 * 1024 * 1024;

/// How much is written between one look at the room left and the next.
const STEP: u64 = 64 * 1024 * 1024;

/// The bytes free to this process on the drive `path` is on. `None` where
/// that cannot be found out.
pub fn free(path: &Path) -> Option<u64> {
    imp::free(path)
}

/// Whether `bytes` more can be written under `folder` and leave the
/// reserve. True where the room left cannot be found out.
pub fn room_for(folder: &Path, bytes: u64) -> bool {
    free(folder).is_none_or(|free| free >= bytes.saturating_add(RESERVE))
}

/// An error unless the drive `folder` is on has more than `floor` free.
pub fn above(folder: &Path, floor: u64) -> io::Result<()> {
    match free(folder) {
        Some(free) if free < floor => Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "the drive {} is on has {} free, and {} is always left free",
                folder.display(),
                size(free),
                size(floor)
            ),
        )),
        _ => Ok(()),
    }
}

/// An error unless the drive `folder` is on has more than the reserve
/// free.
pub fn check(folder: &Path) -> io::Result<()> {
    above(folder, RESERVE)
}

/// A count of bytes for a person: `1.5 GiB`.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Something written to that stops with an error once the drive it is on
/// is down to the reserve.
pub struct Guarded<W> {
    inner: W,
    folder: PathBuf,
    floor: u64,
    since: u64,
}

impl<W> Guarded<W> {
    /// `inner` is a file under `folder`.
    pub fn new(inner: W, folder: &Path) -> Self {
        Guarded::with_floor(inner, folder, RESERVE)
    }

    pub fn with_floor(inner: W, folder: &Path, floor: u64) -> Self {
        Guarded {
            inner,
            folder: folder.to_path_buf(),
            floor,
            since: 0,
        }
    }
}

impl<W> Guarded<W> {
    /// What is written to.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }
}

impl<W: Write> Write for Guarded<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.since >= STEP {
            above(&self.folder, self.floor)?;
            self.since = 0;
        }
        let written = self.inner.write(buf)?;
        self.since += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Seek> Seek for Guarded<W> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

/// Looks at the room left as a working copy is written: at its start, and
/// again each time another [`STEP`] has gone to it.
pub(crate) struct Watch {
    floor: u64,
    since: u64,
}

impl Watch {
    pub(crate) fn new(floor: u64) -> Self {
        // The first look is before anything is written.
        Watch { floor, since: STEP }
    }

    pub(crate) fn wrote(&mut self, folder: &Path, bytes: u64) -> io::Result<()> {
        if self.since >= STEP {
            above(folder, self.floor)?;
            self.since = 0;
        }
        self.since += bytes;
        Ok(())
    }
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub fn free(path: &Path) -> Option<u64> {
        let path = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut found = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `path` is a terminated string and `found` is room for
        // what the call fills in; it is read only when the call succeeds.
        let found = unsafe {
            if libc::statvfs(path.as_ptr(), found.as_mut_ptr()) != 0 {
                return None;
            }
            found.assume_init()
        };
        Some((found.f_bavail as u64).saturating_mul(found.f_frsize as u64))
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::free;
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn free(_path: &std::path::Path) -> Option<u64> {
        None
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    #[cfg(windows)]
    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[cfg(not(windows))]
    fn wide(path: &Path) -> Vec<u16> {
        path.to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn free(path: &Path) -> Option<u64> {
        let path = wide(path);
        let mut free = 0u64;
        // SAFETY: `path` is a terminated wide string and `free` is where
        // the call writes its one answer.
        let found =
            unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut free, null_mut(), null_mut()) };
        (found != 0).then_some(free)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_left_is_found_and_a_floor_above_it_is_an_error() {
        let folder = std::env::temp_dir();
        let free = free(&folder).expect("the room left can be found out here");
        assert!(free > 0);
        assert!(above(&folder, 0).is_ok());
        let error = above(&folder, u64::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert!(error.to_string().contains("is always left free"));
        assert!(room_for(&folder, 0) || free < RESERVE);
        assert!(!room_for(&folder, u64::MAX - RESERVE));
        // A folder that is not there: nothing is known, so nothing is
        // refused.
        assert!(room_for(Path::new("/no/such/folder/anywhere"), u64::MAX));
    }

    #[test]
    fn writing_stops_at_the_floor_and_not_before_a_step_has_gone() {
        let folder = std::env::temp_dir();
        let mut out = Guarded::with_floor(Vec::new(), &folder, u64::MAX);
        let block = vec![0u8; 1024 * 1024];
        // The room is looked at once a step has been written.
        for _ in 0..STEP / block.len() as u64 {
            out.write_all(&block).unwrap();
        }
        let error = out.write_all(&block).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        // With room to spare, nothing stops it.
        let mut out = Guarded::with_floor(Vec::new(), &folder, 0);
        for _ in 0..=STEP / block.len() as u64 {
            out.write_all(&block).unwrap();
        }
    }

    #[test]
    fn sizes_are_written_for_a_person() {
        assert_eq!(size(512), "512 bytes");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(RESERVE), "1.0 GiB");
    }
}
