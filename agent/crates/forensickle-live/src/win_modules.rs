//! The modules each process has loaded, from Windows' own snapshot of a
//! process.
//!
//! `CreateToolhelp32Snapshot` is asked for the modules of one process at
//! a time, of both the 64-bit and the 32-bit kind. It reads the process's
//! own list of what it has loaded, which is the list a debugger shows.
//! Nothing is written to the process.
//!
//! Processes that belong to the system are only opened for a caller with
//! the debug privilege, which an administrator holds and must switch on.
//! It is switched on in this process's own token. A protected process,
//! such as an anti-malware service, refuses all the same.

use std::mem::{size_of, zeroed};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_BAD_LENGTH, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};

use crate::process_modules::Module;
use crate::win::wide_to_string;

/// Lets the processes of the system be listed too. See the module's notes.
pub fn allow_system_processes() {
    crate::win_handles::allow_debug();
}

/// Every module of one process, in the order Windows lists them: the
/// program itself first. An error where Windows will not say, which it
/// will not for a protected process or one that has just exited.
pub fn modules(pid: u32) -> std::io::Result<Vec<Module>> {
    let mut found = Vec::new();
    // SAFETY: the snapshot handle is checked before use and closed before
    // returning; `entry` is a correctly sized, initialised MODULEENTRY32W.
    unsafe {
        let mut snapshot = INVALID_HANDLE_VALUE;
        // Windows asks for the call to be made again while the process is
        // loading or unloading something.
        for _ in 0..8 {
            snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snapshot != INVALID_HANDLE_VALUE {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_BAD_LENGTH as i32) {
                return Err(error);
            }
        }
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let mut entry: MODULEENTRY32W = zeroed();
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut more = Module32FirstW(snapshot, &mut entry);
        while more != 0 {
            found.push(Module {
                name: wide_to_string(&entry.szModule),
                path: wide_to_string(&entry.szExePath),
                base: entry.modBaseAddr as usize as u64,
                size: u64::from(entry.modBaseSize),
            });
            more = Module32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    Ok(found)
}
