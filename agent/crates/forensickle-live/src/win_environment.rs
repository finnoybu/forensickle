//! `process_environment` on Windows: the environment variables of every
//! running process, as each process holds them at the moment of
//! collection.
//!
//! A process is given its variables when it starts, and may change them
//! after; the registry holds only what new processes start with. So this
//! is where a variable set for one process alone shows: a `PATH` or
//! `COMSPEC` turned to a folder of an intruder's, a proxy set for one
//! program, a variable that tells a runtime to load code it was not
//! written to (`COR_PROFILER`, `JAVA_TOOL_OPTIONS`...), or a secret passed
//! to a program this way.
//!
//! Windows keeps a process's variables in its own memory, in one block of
//! UTF-16 text (`name=value`, each ended by a nought, the block by two),
//! found through the process's environment block (PEB). The block is read
//! with `ReadProcessMemory`; nothing is written to the process. As for the
//! modules of a process, the debug privilege is switched on so that the
//! system's processes can be opened; a protected process refuses all the
//! same, and has one row with only the error.
//!
//! Windows' own variables for each drive's current folder have names that
//! begin with `=` (`=C:` holding `C:\Users\ada`); the name is everything up
//! to the next `=`.
//!
//! One entry for each variable:
//!   pid, process_name   the process
//!   variable, value     the variable, as the process holds it
//!   error               why a process's variables could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct WindowsProcessEnvironment;

const FIELDS: [&str; 5] = ["pid", "process_name", "variable", "value", "error"];

/// An entry for each variable in a block as Windows keeps it.
pub fn block_entries(
    pid: u32,
    process: &str,
    found: Result<Vec<u16>, String>,
    out: &mut Vec<Value>,
) {
    let mut start = Map::new();
    for field in FIELDS {
        start.insert(field.to_string(), Value::Null);
    }
    start.insert("pid".into(), json!(pid));
    start.insert("process_name".into(), json!(process));
    let units = match found {
        Ok(units) => units,
        Err(why) => {
            start.insert("error".into(), json!(why));
            out.push(Value::Object(start));
            return;
        }
    };
    // Two noughts end the block: an empty text is its end.
    for text in units.split(|unit| *unit == 0) {
        if text.is_empty() {
            break;
        }
        let text = String::from_utf16_lossy(text);
        // A name may begin with `=`; it ends at the next one.
        let split = text
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '=')
            .map(|(at, _)| at);
        let mut entry = start.clone();
        match split {
            Some(at) => {
                entry.insert("variable".into(), json!(&text[..at]));
                entry.insert("value".into(), json!(&text[at + 1..]));
            }
            None => {
                entry.insert("variable".into(), json!(text));
            }
        }
        out.push(Value::Object(entry));
    }
}

impl LiveCollector for WindowsProcessEnvironment {
    fn artifact_id(&self) -> &'static str {
        "process_environment"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            crate::win_handles::allow_debug();
            let processes = native::processes().map_err(|e| {
                LiveError::Failed(format!("the processes could not be listed: {e}"))
            })?;
            let mut out = Vec::new();
            for (pid, name) in processes {
                // The idle process and the kernel's own have no block.
                if pid == 0 || pid == 4 {
                    continue;
                }
                match native::environment(pid) {
                    // Gone since it was listed.
                    Err(e) if e.raw_os_error() == Some(87) => continue,
                    found => block_entries(
                        pid,
                        &name,
                        found.map_err(|e| format!("its variables could not be read: {e}")),
                        &mut out,
                    ),
                }
            }
            Ok(out)
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "this process environment is only read on Windows".into(),
        ))
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod native {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    /// Where, in a 64-bit process, the PEB holds the address of the
    /// process's parameters, and they the block and its size.
    const PEB_PARAMETERS: usize = 0x20;
    const PARAMETERS_ENVIRONMENT: usize = 0x80;
    const PARAMETERS_ENVIRONMENT_SIZE: usize = 0x3f0;
    /// No block is near this; a larger size is not believed.
    const MOST: usize = 16 << 20;

    /// What `ProcessBasicInformation` gives (`PROCESS_BASIC_INFORMATION`).
    #[repr(C)]
    struct Basic {
        exit_status: i32,
        peb: *mut c_void,
        affinity: usize,
        base_priority: i32,
        pid: usize,
        parent_pid: usize,
    }

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was opened here and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Every process, by number and name.
    pub fn processes() -> std::io::Result<Vec<(u32, String)>> {
        // SAFETY: the snapshot is closed by `Owned`, and the entry is
        // passed with its size set as the calls require.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let snapshot = Owned(snapshot);
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut out = Vec::new();
            let mut more = Process32FirstW(snapshot.0, &mut entry) != 0;
            while more {
                out.push((
                    entry.th32ProcessID,
                    crate::win::wide_to_string(&entry.szExeFile),
                ));
                more = Process32NextW(snapshot.0, &mut entry) != 0;
            }
            Ok(out)
        }
    }

    /// `size` bytes of the process's memory at `at`.
    unsafe fn read(process: HANDLE, at: usize, size: usize) -> std::io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; size];
        let mut done = 0usize;
        if ReadProcessMemory(
            process,
            at as *const c_void,
            bytes.as_mut_ptr().cast(),
            size,
            &mut done,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        bytes.truncate(done);
        Ok(bytes)
    }

    unsafe fn word(process: HANDLE, at: usize) -> std::io::Result<usize> {
        let bytes = read(process, at, size_of::<usize>())?;
        let bytes: [u8; size_of::<usize>()] = bytes
            .try_into()
            .map_err(|_| std::io::Error::other("a short read"))?;
        Ok(usize::from_ne_bytes(bytes))
    }

    /// The process's block of variables, as UTF-16 units.
    pub fn environment(pid: u32) -> std::io::Result<Vec<u16>> {
        if size_of::<usize>() != 8 {
            return Err(std::io::Error::other("only read by the 64-bit agent"));
        }
        // SAFETY: the handle is closed by `Owned`; every read is of the
        // other process's memory into a buffer of this one's of the size
        // asked, and what is read is never followed as a pointer here.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if handle.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let process = Owned(handle);
            let mut basic: Basic = zeroed();
            let mut returned = 0u32;
            let status = NtQueryInformationProcess(
                process.0,
                ProcessBasicInformation,
                (&mut basic as *mut Basic).cast(),
                size_of::<Basic>() as u32,
                &mut returned,
            );
            if status != 0 {
                return Err(std::io::Error::other(format!(
                    "Windows would not say where its environment block is (status {status:#x})"
                )));
            }
            let peb = basic.peb as usize;
            let parameters = word(process.0, peb + PEB_PARAMETERS)?;
            let block = word(process.0, parameters + PARAMETERS_ENVIRONMENT)?;
            let size = word(process.0, parameters + PARAMETERS_ENVIRONMENT_SIZE)?;
            if block == 0 || size == 0 || size > MOST {
                return Err(std::io::Error::other("its environment block was not found"));
            }
            let bytes = read(process.0, block, size)?;
            Ok(bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn each_variable_of_a_block_is_an_entry() {
        let mut out = Vec::new();
        block_entries(
            4242,
            "example.exe",
            Ok(units(
                "=C:=C:\\Users\\ada\0Path=C:\\lab\\bin;C:\\Windows\0COR_ENABLE_PROFILING=1\0EMPTY=\0A=b=c\0\0left over\0",
            )),
            &mut out,
        );
        block_entries(
            636,
            "lsass.exe",
            Err("its variables could not be read: Access is denied. (os error 5)".into()),
            &mut out,
        );
        forensickle_parsers::assert_declared_fields(
            "process_environment",
            WindowsProcessEnvironment.fields(),
            &out,
        );
        assert_eq!(out.len(), 6);
        assert_eq!(out[0]["variable"], "=C:");
        assert_eq!(out[0]["value"], "C:\\Users\\ada");
        assert_eq!(out[1]["variable"], "Path");
        assert_eq!(out[2]["value"], "1");
        assert_eq!(out[3]["value"], "");
        assert_eq!(out[4]["variable"], "A");
        assert_eq!(out[4]["value"], "b=c");
        assert_eq!(out[5]["pid"], 636);
        assert_eq!(out[5]["variable"], Value::Null);
        assert!(out[5]["error"].is_string());
    }
}
