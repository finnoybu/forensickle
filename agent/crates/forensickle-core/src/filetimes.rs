//! The one file time the standard library does not give: when a file's
//! record last changed.
//!
//! On NTFS this is the fourth timestamp, updated when the content or the
//! metadata (name, attributes, security) changes, and not settable through
//! the ordinary API, which makes it useful against timestamp tampering. On
//! macOS and Linux it is the inode change time.

use std::path::Path;

/// Change time in UTC epoch milliseconds. Opens the file for attributes
/// only, which does not touch its access time.
pub fn changed(path: &Path) -> Option<i64> {
    imp::changed(path)
}

/// 100-nanosecond intervals since 1601 to UTC epoch milliseconds. Zero and
/// negative values mean "not recorded".
#[cfg_attr(not(windows), allow(dead_code))]
fn filetime_to_epoch_ms(ticks: i64) -> Option<i64> {
    const EPOCH_DIFFERENCE_MS: i64 = 11_644_473_600_000;
    (ticks > 0).then(|| ticks / 10_000 - EPOCH_DIFFERENCE_MS)
}

#[cfg(unix)]
mod imp {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub fn changed(path: &Path) -> Option<i64> {
        let metadata = path.metadata().ok()?;
        Some(metadata.ctime() * 1000 + metadata.ctime_nsec() / 1_000_000)
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::changed;
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn changed(_path: &std::path::Path) -> Option<i64> {
        None
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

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

    pub fn changed(path: &Path) -> Option<i64> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and outlives the call; `info` is
        // a live local of the size passed; the handle is closed before
        // returning.
        unsafe {
            let open = |flags| {
                CreateFileW(
                    name.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    flags,
                    null_mut(),
                )
            };
            let mut handle = open(FILE_FLAG_BACKUP_SEMANTICS);
            if handle == INVALID_HANDLE_VALUE {
                // Some links cannot be followed by opening them: the aliases
                // Windows makes for Store apps, for one. The link is a file
                // with times of its own, so read those.
                handle = open(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            }
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: FILE_BASIC_INFO = std::mem::zeroed();
            let ok = GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            );
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            super::filetime_to_epoch_ms(info.ChangeTime)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetimes_convert_and_zero_means_not_recorded() {
        // 2025-11-30T23:25:25.292Z
        assert_eq!(
            filetime_to_epoch_ms(134_090_187_252_920_392),
            Some(1_764_545_125_292)
        );
        assert_eq!(filetime_to_epoch_ms(0), None);
    }

    #[test]
    fn a_file_just_written_changed_just_now() {
        let path = std::env::temp_dir().join(format!("forensickle-changed-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let changed = changed(&path);
        std::fs::remove_file(&path).unwrap();
        let now = crate::time::epoch_ms_now();
        let changed = changed.expect("no change time");
        assert!(
            (now - changed).abs() < 60_000,
            "changed {changed}, now {now}"
        );
        assert_eq!(super::changed(Path::new("/definitely/not/here")), None);
    }
}
