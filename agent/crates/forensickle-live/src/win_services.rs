//! What the Windows service manager and shell know that the registry does
//! not: which services are running, and the words behind a name stored as
//! a reference into a file.

use std::collections::HashMap;
use std::ptr::null;

use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL,
};
use windows_sys::Win32::UI::Shell::SHLoadIndirectString;

use crate::ServiceStatus;

/// Every kind of service and driver, including the per-user ones.
const EVERY_TYPE: u32 = 0x3ff;

/// The state of every service and driver the service manager knows, by
/// name in lower case.
pub fn service_states() -> Result<HashMap<String, ServiceStatus>, String> {
    let mut found = HashMap::new();
    // SAFETY: the manager handle is checked before use and closed before
    // returning. The buffer is 8-byte aligned (it is a Vec<u64>), its size
    // in bytes is what is passed, and only the number of records the call
    // reports are read. Each record's name points into the same buffer,
    // which is still alive while the name is copied out.
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() {
            return Err(format!(
                "the service manager could not be opened: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut buffer: Vec<u64> = vec![0; 32 * 1024];
        let mut resume = 0u32;
        let outcome = loop {
            let (mut needed, mut returned) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                EVERY_TYPE,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                null(),
            );
            let more = ok == 0 && GetLastError() == ERROR_MORE_DATA;
            if ok == 0 && !more {
                break Err(format!(
                    "services could not be listed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let records = buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for index in 0..returned as usize {
                let record = &*records.add(index);
                let status = &record.ServiceStatusProcess;
                found.insert(
                    wide_pointer(record.lpServiceName).to_lowercase(),
                    ServiceStatus {
                        display_name: wide_pointer(record.lpDisplayName),
                        state: status.dwCurrentState,
                        process_id: status.dwProcessId,
                        controls_accepted: status.dwControlsAccepted,
                    },
                );
            }
            if !more {
                break Ok(());
            }
            // Nothing fitted: one record is larger than the buffer.
            if returned == 0 {
                buffer.resize((needed as usize).div_ceil(8) + 1024, 0);
            }
        };
        CloseServiceHandle(manager);
        outcome?;
    }
    Ok(found)
}

/// The text a reference such as `@%SystemRoot%\system32\x.dll,-100` stands
/// for, in this machine's language. `None` if Windows cannot resolve it.
pub fn indirect_text(stored: &str) -> Option<String> {
    let source: Vec<u16> = stored.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = vec![0u16; 2048];
    // SAFETY: `source` is NUL-terminated and `out` is writable for the
    // length passed; Windows writes a NUL-terminated string within it.
    let result = unsafe {
        SHLoadIndirectString(source.as_ptr(), out.as_mut_ptr(), out.len() as u32, null())
    };
    if result < 0 {
        return None;
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    let text = String::from_utf16_lossy(&out[..end]);
    // Unresolved, Windows hands the reference back as it was.
    (!text.is_empty() && text != stored).then_some(text)
}

/// SAFETY: `text` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn wide_pointer(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    while *text.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_service_manager_reports_a_running_service_and_a_driver() {
        let states = service_states().expect("the service manager answers");
        // The event log service runs on every Windows machine.
        let log = states.get("eventlog").expect("EventLog is a service");
        assert_eq!(log.state, 4);
        assert_ne!(log.process_id, 0);
        assert!(!log.display_name.is_empty());
        // Drivers are listed too, and have no process.
        let disk = states.get("disk").expect("disk is a driver");
        assert_eq!(disk.process_id, 0);
    }

    #[test]
    fn a_reference_resolves_to_words_and_a_broken_one_does_not() {
        let text = indirect_text(r"@%SystemRoot%\system32\wevtsvc.dll,-200")
            .expect("the event log service's name resolves");
        assert!(!text.is_empty() && !text.starts_with('@'), "{text}");
        assert_eq!(indirect_text(r"@C:\no\such\file.dll,-1"), None);
        assert_eq!(indirect_text("Plain text"), None);
    }
}
