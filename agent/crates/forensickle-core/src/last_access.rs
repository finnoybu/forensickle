//! Whether Windows keeps files' last-access times on this machine.
//!
//! A file opened in the ordinary way may have its last-access time set
//! by the opening, where Windows has that turned on; one read straight
//! from the volume does not. A package says how each source was read,
//! and says here which way the machine was set, so that a reader of the
//! package can tell what the collection may have changed.

use serde::{Deserialize, Serialize};

/// The machine's setting as a collection found it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastAccess {
    /// `NtfsDisableLastAccessUpdate` as the registry holds it.
    pub setting: u32,
    /// What that means.
    pub meaning: String,
}

/// What a value of `NtfsDisableLastAccessUpdate` means. The low two bits
/// say whether the times are kept and who chose.
pub fn meaning(setting: u32) -> &'static str {
    match setting & 3 {
        0 => "kept (set by a person)",
        1 => "not kept (set by a person)",
        2 => "kept (left to Windows)",
        _ => "not kept (left to Windows)",
    }
}

/// The setting on the machine this runs on: none where it cannot be read
/// or the system has no such setting.
pub fn now() -> Option<LastAccess> {
    let setting = read()?;
    Some(LastAccess {
        setting,
        meaning: meaning(setting).to_string(),
    })
}

#[cfg(windows)]
fn read() -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };

    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() };
    let key = wide("SYSTEM\\CurrentControlSet\\Control\\FileSystem");
    let name = wide("NtfsDisableLastAccessUpdate");
    let mut setting = 0u32;
    let mut bytes = std::mem::size_of::<u32>() as u32;
    // SAFETY: each pointer is to a live local buffer that ends in a
    // terminator, and the number written to is passed with its size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut setting as *mut u32).cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS).then_some(setting)
}

#[cfg(not(windows))]
fn read() -> Option<u32> {
    None
}

/// Opens a file of the endpoint for reading without its last-access time
/// being set by what is read from it.
///
/// Windows sets a file's last-access time when it is read, where the
/// machine keeps those times, unless it is told for that handle to leave
/// the time alone. Telling it takes the right to write the file's
/// attributes, so the file is opened with that right beside the right to
/// read: nothing is written to the file or to its attributes. Where the
/// file cannot be opened that way (no such right, or a volume that cannot
/// be written to) it is opened to read only, as it was before, and the
/// time may then be set. A file whose permissions refuse even an
/// administrator is opened with the backup right where it is held.
/// Elsewhere than on Windows this is `File::open`.
pub fn open(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{FILETIME, GENERIC_READ};
        use windows_sys::Win32::Storage::FileSystem::{SetFileTime, FILE_WRITE_ATTRIBUTES};

        let with_attributes = std::fs::OpenOptions::new()
            .access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES)
            .open(path);
        if let Ok(file) = with_attributes {
            // Both halves all ones: "leave this time as it is for
            // whatever is done through this handle".
            let leave = FILETIME {
                dwLowDateTime: u32::MAX,
                dwHighDateTime: u32::MAX,
            };
            // SAFETY: the handle is that of the file just opened, which
            // lives past the call, and the pointer is to a live local.
            // A refusal leaves the file as readable as it was.
            unsafe {
                SetFileTime(
                    file.as_raw_handle().cast(),
                    std::ptr::null(),
                    &leave,
                    std::ptr::null(),
                );
            }
            return Ok(file);
        }
    }
    let opened = std::fs::File::open(path);
    #[cfg(windows)]
    if opened
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        && crate::privilege::backup() == Some(true)
    {
        return for_backup(path);
    }
    opened
}

/// Opens a file whose permissions refuse this account, administrators
/// among them, with Windows' backup right (see `privilege::backup`): it
/// is read whatever they say. The right reaches only to reading, not to
/// telling Windows to leave the last-access time alone, which takes the
/// right to write the file's attributes; where the machine keeps those
/// times, this read may set it.
#[cfg(windows)]
fn for_backup(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    std::fs::OpenOptions::new()
        .access_mode(GENERIC_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file read through `open` keeps the last-access time it had. The
    /// same file read in the ordinary way is the check that the machine
    /// sets these times at all: where it does not, nothing is shown and
    /// the test says so.
    #[test]
    #[cfg(windows)]
    fn a_file_read_through_open_keeps_its_last_access_time() {
        use std::io::Read;
        use std::time::{Duration, SystemTime};

        let dir = std::env::temp_dir().join(format!("fs-last-access-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("read.txt");
        std::fs::write(&path, vec![b'a'; 64 * 1024]).unwrap();
        // Long ago, so that a time set now is plainly another.
        let then = SystemTime::now() - Duration::from_secs(40 * 24 * 60 * 60);
        let set = || {
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_times(std::fs::FileTimes::new().set_accessed(then))
                .unwrap();
        };
        let accessed = || std::fs::metadata(&path).unwrap().accessed().unwrap();
        let near = |a: SystemTime, b: SystemTime| {
            a.duration_since(b)
                .or_else(|_| b.duration_since(a))
                .unwrap()
                < Duration::from_secs(60)
        };

        set();
        assert!(near(accessed(), then), "the time was set to begin with");
        let mut contents = Vec::new();
        open(&path).unwrap().read_to_end(&mut contents).unwrap();
        assert_eq!(contents.len(), 64 * 1024);
        let after_ours = accessed();

        set();
        contents.clear();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut contents)
            .unwrap();
        let after_ordinary = accessed();
        let _ = std::fs::remove_dir_all(&dir);

        if near(after_ordinary, then) {
            eprintln!("this machine does not set last-access times: nothing was shown");
            return;
        }
        assert!(
            near(after_ours, then),
            "the time moved by {:?}",
            after_ours.duration_since(then)
        );
    }

    #[test]
    fn the_low_two_bits_say_whether_the_times_are_kept_and_who_chose() {
        assert_eq!(meaning(0), "kept (set by a person)");
        assert_eq!(meaning(1), "not kept (set by a person)");
        assert_eq!(meaning(0x8000_0002), "kept (left to Windows)");
        assert_eq!(meaning(0x8000_0003), "not kept (left to Windows)");
    }

    #[test]
    #[cfg(windows)]
    fn the_setting_of_this_machine_is_read() {
        let found = now().expect("Windows has the setting");
        assert_eq!(found.meaning, meaning(found.setting));
    }
}
