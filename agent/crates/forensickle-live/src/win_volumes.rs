//! The volumes this machine has a drive letter for.

use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, QueryDosDeviceW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, SEM_FAILCRITICALERRORS};

use crate::Volume;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

/// Every fixed or removable drive with a volume in it.
pub fn volumes() -> Vec<Volume> {
    let mut found = Vec::new();
    // SAFETY: every string passed is NUL-terminated and outlives its call;
    // every buffer is writable for the length passed with it; the pointers
    // for what is not wanted are null, which these functions allow.
    unsafe {
        // A card reader with no card in it would otherwise put a dialog on
        // the screen asking for one.
        let mut before = 0u32;
        SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut before);
        let drives = GetLogicalDrives();
        for index in 0..26u8 {
            if drives & (1 << index) == 0 {
                continue;
            }
            let letter = format!("{}:", (b'A' + index) as char);
            let root: Vec<u16> = format!("{letter}\\\0").encode_utf16().collect();
            if !matches!(GetDriveTypeW(root.as_ptr()), DRIVE_REMOVABLE | DRIVE_FIXED) {
                continue;
            }
            let mut serial = 0u32;
            let mut format = [0u16; 64];
            let known = GetVolumeInformationW(
                root.as_ptr(),
                null_mut(),
                0,
                &mut serial,
                null_mut(),
                null_mut(),
                format.as_mut_ptr(),
                format.len() as u32,
            );
            if known == 0 {
                continue;
            }
            let name: Vec<u16> = format!("{letter}\0").encode_utf16().collect();
            let mut device = vec![0u16; 1024];
            let written = QueryDosDeviceW(name.as_ptr(), device.as_mut_ptr(), device.len() as u32);
            let device = if written == 0 {
                String::new()
            } else {
                let end = device.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&device[..end])
            };
            found.push(Volume {
                letter,
                serial,
                device,
                file_system: {
                    let end = format.iter().position(|&c| c == 0).unwrap_or(0);
                    String::from_utf16_lossy(&format[..end])
                },
            });
        }
        SetThreadErrorMode(before, null_mut());
    }
    found
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_drive_windows_is_on_is_a_volume_with_a_device() {
        let windows = std::env::var("SystemRoot").expect("SystemRoot is set");
        let found = volumes();
        let system = found
            .iter()
            .find(|v| v.letter.eq_ignore_ascii_case(&windows[..2]))
            .expect("the system drive is listed");
        assert!(
            system
                .device
                .to_ascii_uppercase()
                .starts_with(r"\DEVICE\HARDDISKVOLUME"),
            "{}",
            system.device
        );
        assert_eq!(system.file_system, "NTFS");
        // No two drives are the same volume.
        let mut devices: Vec<&str> = found.iter().map(|v| v.device.as_str()).collect();
        devices.sort_unstable();
        devices.dedup();
        assert_eq!(devices.len(), found.len());
    }
}
