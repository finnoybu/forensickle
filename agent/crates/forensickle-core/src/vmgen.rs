//! The VM Generation ID: how a virtual machine learns it has been cloned.
//!
//! A hypervisor gives each virtual machine a 128-bit value and changes it
//! whenever the machine stops being the same continuous instance: when it
//! is cloned, copied, imported, restored from a backup, or started from a
//! snapshot. It stays the same across reboots and live migration. Unlike
//! the firmware UUID, which describes the machine's configuration and
//! travels with a copy, this describes the instance and breaks on a copy.
//!
//! It is the one value readable from inside a virtual machine that tells
//! two clones apart when everything else about them is identical.
//!
//! Windows exposes it through the `VmGenerationCounter` device, which only
//! exists on a virtual machine whose hypervisor provides the ID, and which
//! only an administrator may read.

/// What reading the generation ID found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Generation {
    /// 32 lower-case hex digits, most significant half first.
    Id(String),
    /// No such device: a physical machine, or a hypervisor that does not
    /// provide the ID.
    Absent,
    /// The device is there but could not be read, normally because the
    /// agent is not elevated. The machine is virtual, and its fingerprint
    /// cannot be computed in full.
    Unreadable,
}

pub fn read() -> Generation {
    imp::read()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format(low: u64, high: u64) -> String {
    format!("{high:016x}{low:016x}")
}

#[cfg(not(windows))]
mod imp {
    use super::Generation;

    // Linux has a driver for the device but does not hand the value to
    // user space, and macOS has no equivalent. Not read yet on either.
    pub fn read() -> Generation {
        Generation::Absent
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::read;
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ,
        GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use super::Generation;

    /// `CTL_CODE(FILE_DEVICE_ACPI, 0x1, METHOD_BUFFERED, FILE_READ_ACCESS |
    /// FILE_WRITE_ACCESS)`, from Microsoft's vmgenerationcounter.h.
    const IOCTL_VMGENCOUNTER_READ: u32 = (0x32 << 16) | (0x3 << 14) | (0x1 << 2);

    pub fn read() -> Generation {
        let name: Vec<u16> = "\\\\.\\VmGenerationCounter"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `name` is NUL-terminated and outlives the call; `counter`
        // is a live local of the size passed; the handle is closed before
        // returning.
        unsafe {
            let handle = CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return match GetLastError() {
                    ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Generation::Absent,
                    _ => Generation::Unreadable,
                };
            }
            // Two 64-bit halves: GenerationCount, then GenerationCountHigh.
            let mut counter = [0u64; 2];
            let mut returned = 0u32;
            let ok = DeviceIoControl(
                handle,
                IOCTL_VMGENCOUNTER_READ,
                null(),
                0,
                counter.as_mut_ptr().cast(),
                std::mem::size_of_val(&counter) as u32,
                &mut returned,
                null_mut(),
            );
            CloseHandle(handle);
            if ok == 0 || returned as usize != std::mem::size_of_val(&counter) {
                return Generation::Unreadable;
            }
            Generation::Id(super::format(counter[0], counter[1]))
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn the_control_code_matches_the_published_header() {
            assert_eq!(super::IOCTL_VMGENCOUNTER_READ, 0x0032_C004);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_halves_are_written_most_significant_first() {
        assert_eq!(
            format(0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00),
            "99aabbccddeeff001122334455667788"
        );
        assert_eq!(format(1, 0).len(), 32);
    }

    #[test]
    fn reading_never_panics_and_gives_a_well_formed_answer() {
        match read() {
            Generation::Id(id) => {
                assert_eq!(id.len(), 32);
                assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
            }
            Generation::Absent | Generation::Unreadable => {}
        }
    }
}
