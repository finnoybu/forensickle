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
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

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

#[cfg(test)]
mod tests {
    use super::*;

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
