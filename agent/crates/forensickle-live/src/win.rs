//! Process details read directly from the Windows API.
//!
//! One pass over the process table, then for each process a handle opened
//! with the least access that answers the questions asked of it
//! (`PROCESS_QUERY_LIMITED_INFORMATION`). Nothing here reads another
//! process's memory: the command line comes from the kernel, not from the
//! target's address space.
//!
//! Every value is optional because every call can be refused: protected
//! processes refuse most of them even to an administrator.

use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW,
    LookupPrivilegeNameW, TokenElevation, TokenGroups, TokenIntegrityLevel, TokenPrimaryGroup,
    TokenPrivileges, TokenUser, LUID_AND_ATTRIBUTES, PSID, SID_AND_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIMARY_GROUP,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessIoCounters, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, IO_COUNTERS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

/// The most memory this process has held at one time so far.
pub fn peak_memory() -> Option<u64> {
    // SAFETY: the handle is the pseudo-handle of this process, which needs
    // no closing, and `memory` is a counter block of the size it is said
    // to be.
    unsafe {
        let mut memory: PROCESS_MEMORY_COUNTERS = zeroed();
        memory.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let own = windows_sys::Win32::System::Threading::GetCurrentProcess();
        (K32GetProcessMemoryInfo(own, &mut memory, memory.cb) != 0)
            .then_some(memory.PeakWorkingSetSize as u64)
    }
}

/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
/// The longest path or command line Windows allows, in UTF-16 units.
const MAX_WIDE: usize = 32_768;

#[derive(Debug, Default)]
pub struct WinProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub threads: u32,
    pub path: Option<String>,
    /// Exactly as the process was started, quoting included.
    pub command_line: Option<String>,
    /// UTC epoch milliseconds.
    pub created: Option<i64>,
    /// Set when the process has exited but is still listed because
    /// something holds a handle to it. UTC epoch milliseconds.
    pub terminated: Option<i64>,
    pub user_time_ms: Option<u64>,
    pub kernel_time_ms: Option<u64>,
    pub handles: Option<u32>,
    pub read_operations: Option<u64>,
    pub write_operations: Option<u64>,
    pub bytes_read: Option<u64>,
    pub bytes_write: Option<u64>,
    /// Working set, in bytes.
    pub memory: Option<u64>,
    pub session_id: Option<u32>,
    pub token: Option<Token>,
}

#[derive(Debug, Default)]
pub struct Token {
    /// `DOMAIN\name`, or the name alone where there is no domain.
    pub user: Option<String>,
    pub sid: Option<String>,
    pub elevated: Option<bool>,
    pub integrity_level: Option<&'static str>,
    pub primary_group: Option<String>,
    pub profile_dir: Option<String>,
    pub groups: Vec<Group>,
    pub privileges: Vec<Privilege>,
}

#[derive(Debug)]
pub struct Group {
    pub sid: String,
    pub name: Option<String>,
    pub attributes: Vec<&'static str>,
}

#[derive(Debug)]
pub struct Privilege {
    pub name: String,
    pub attributes: Vec<&'static str>,
}

/// Closes the handle when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by the API and is closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Account names by SID. A lookup can go to a domain controller, and the
/// same few accounts and groups own every process, so each is asked once.
#[derive(Default)]
struct Names(HashMap<String, Option<String>>);

impl Names {
    /// SAFETY: `sid` must point to a valid SID.
    unsafe fn resolve(&mut self, sid: PSID) -> (Option<String>, Option<String>) {
        let Some(text) = sid_string(sid) else {
            return (None, None);
        };
        let name = self
            .0
            .entry(text.clone())
            .or_insert_with(|| account_name(sid))
            .clone();
        (Some(text), name)
    }
}

pub(crate) fn wide_to_string(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// The text a NUL-terminated wide string points at, or nothing for a null
/// pointer or an empty string.
///
/// # Safety
/// `text` must be null or point at a NUL-terminated string that is live.
pub(crate) unsafe fn wide_ptr_to_string(text: *const u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut length = 0usize;
    while *text.add(length) != 0 {
        length += 1;
    }
    let found = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
    (!found.is_empty()).then_some(found)
}

fn filetime(time: &FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// Every process on the system. `with_tokens` adds the owner and token
/// details, which cost several more calls per process.
pub fn list(with_tokens: bool) -> std::io::Result<Vec<WinProcess>> {
    let mut processes = Vec::new();
    // SAFETY: the snapshot handle is checked before use and closed by
    // `Owned`; `entry` is a correctly sized, initialised PROCESSENTRY32W.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let snapshot = Owned(snapshot);
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.0, &mut entry);
        while more != 0 {
            processes.push(WinProcess {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name: wide_to_string(&entry.szExeFile),
                threads: entry.cntThreads,
                ..WinProcess::default()
            });
            more = Process32NextW(snapshot.0, &mut entry);
        }
    }

    let mut names = Names::default();
    let mut wide = vec![0u16; MAX_WIDE];
    for process in &mut processes {
        // SAFETY: see `describe`.
        unsafe { describe(process, with_tokens, &mut names, &mut wide) };
    }
    Ok(processes)
}

/// Fills in everything that needs a handle to the process.
///
/// SAFETY: `wide` must hold `MAX_WIDE` units. Every out-pointer passed to
/// the API below points at a live local of the type and size the call states.
unsafe fn describe(
    process: &mut WinProcess,
    with_tokens: bool,
    names: &mut Names,
    wide: &mut [u16],
) {
    let mut session = 0u32;
    if ProcessIdToSessionId(process.pid, &mut session) != 0 {
        process.session_id = Some(session);
    }
    if process.pid == 0 {
        return; // the idle process is not a real process and cannot be opened
    }
    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process.pid);
    if handle.is_null() {
        return;
    }
    let handle = Owned(handle);

    let mut length = wide.len() as u32;
    if QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, wide.as_mut_ptr(), &mut length) != 0
    {
        let path = String::from_utf16_lossy(&wide[..(length as usize).min(wide.len())]);
        if !path.is_empty() {
            process.path = Some(path);
        }
    }

    process.command_line = command_line(handle.0);

    let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
        (zeroed(), zeroed(), zeroed(), zeroed());
    if GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) != 0 {
        let created = filetime(&created);
        if created > UNIX_EPOCH_AS_FILETIME {
            process.created = Some(((created - UNIX_EPOCH_AS_FILETIME) / 10_000) as i64);
        }
        let exited = filetime(&exited);
        if exited > UNIX_EPOCH_AS_FILETIME {
            process.terminated = Some(((exited - UNIX_EPOCH_AS_FILETIME) / 10_000) as i64);
        }
        process.kernel_time_ms = Some(filetime(&kernel) / 10_000);
        process.user_time_ms = Some(filetime(&user) / 10_000);
    }

    let mut handles = 0u32;
    if GetProcessHandleCount(handle.0, &mut handles) != 0 {
        process.handles = Some(handles);
    }

    let mut io: IO_COUNTERS = zeroed();
    if GetProcessIoCounters(handle.0, &mut io) != 0 {
        process.read_operations = Some(io.ReadOperationCount);
        process.write_operations = Some(io.WriteOperationCount);
        process.bytes_read = Some(io.ReadTransferCount);
        process.bytes_write = Some(io.WriteTransferCount);
    }

    let mut memory: PROCESS_MEMORY_COUNTERS = zeroed();
    memory.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    if K32GetProcessMemoryInfo(handle.0, &mut memory, memory.cb) != 0 {
        process.memory = Some(memory.WorkingSetSize as u64);
    }

    if with_tokens {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(handle.0, TOKEN_QUERY, &mut token) != 0 {
            let token = Owned(token);
            process.token = Some(read_token(token.0, names, wide));
        }
    }
}

/// The command line the process was created with, from the kernel.
///
/// SAFETY: `process` must be an open process handle.
unsafe fn command_line(process: HANDLE) -> Option<String> {
    // A UNICODE_STRING header followed by the longest possible command line.
    let mut buffer = vec![0u64; (size_of::<UNICODE_STRING>() + MAX_WIDE * 2).div_ceil(8)];
    let bytes = buffer.len() * 8;
    let mut returned = 0u32;
    let status = NtQueryInformationProcess(
        process,
        ProcessCommandLineInformation,
        buffer.as_mut_ptr().cast(),
        bytes as u32,
        &mut returned,
    );
    if status < 0 {
        return None;
    }
    let header = &*(buffer.as_ptr() as *const UNICODE_STRING);
    let start = buffer.as_ptr() as usize;
    let text = header.Buffer as usize;
    let length = header.Length as usize;
    // The kernel points the string into the buffer we gave it. Refuse
    // anything that claims to live elsewhere.
    if header.Buffer.is_null() || text < start || text + length > start + bytes {
        return None;
    }
    let units = std::slice::from_raw_parts(header.Buffer, length / 2);
    Some(clean_command_line(units))
}

/// Some programs split their own command line in place, overwriting the
/// separators with NULs. The arguments are still there and still evidence,
/// so the separators are put back as spaces. A NUL is also not storable in
/// most databases.
fn clean_command_line(units: &[u16]) -> String {
    let text = String::from_utf16_lossy(units);
    if text.contains('\0') {
        text.replace('\0', " ").trim_end().to_string()
    } else {
        text
    }
}

/// Reads one variable-length token information class.
///
/// The buffer is `u64`s so that the pointers inside the structures the
/// kernel writes there are correctly aligned.
///
/// SAFETY: `token` must be an open token handle with `TOKEN_QUERY`.
unsafe fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut needed = 0u32;
    GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    let ok = GetTokenInformation(
        token,
        class,
        buffer.as_mut_ptr().cast(),
        (buffer.len() * 8) as u32,
        &mut needed,
    );
    (ok != 0).then_some(buffer)
}

/// SAFETY: `token` must be an open token handle with `TOKEN_QUERY`, and
/// `wide` must hold `MAX_WIDE` units.
unsafe fn read_token(token: HANDLE, names: &mut Names, wide: &mut [u16]) -> Token {
    let mut out = Token::default();

    if let Some(buffer) = token_information(token, TokenUser) {
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        (out.sid, out.user) = names.resolve(user.User.Sid);
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    if GetTokenInformation(
        token,
        TokenElevation,
        (&mut elevation as *mut TOKEN_ELEVATION).cast(),
        size_of::<TOKEN_ELEVATION>() as u32,
        &mut returned,
    ) != 0
    {
        out.elevated = Some(elevation.TokenIsElevated != 0);
    }

    if let Some(buffer) = token_information(token, TokenIntegrityLevel) {
        let label = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        out.integrity_level = integrity_level(label.Label.Sid);
    }

    if let Some(buffer) = token_information(token, TokenPrimaryGroup) {
        let group = &*(buffer.as_ptr() as *const TOKEN_PRIMARY_GROUP);
        out.primary_group = sid_string(group.PrimaryGroup);
    }

    if let Some(buffer) = token_information(token, TokenGroups) {
        let groups = &*(buffer.as_ptr() as *const TOKEN_GROUPS);
        let first = groups.Groups.as_ptr();
        // Never read past what the kernel wrote, whatever the count says.
        let room = (buffer.len() * 8).saturating_sub(first as usize - buffer.as_ptr() as usize)
            / size_of::<SID_AND_ATTRIBUTES>();
        for index in 0..(groups.GroupCount as usize).min(room) {
            let group = &*first.add(index);
            if let (Some(sid), name) = names.resolve(group.Sid) {
                out.groups.push(Group {
                    sid,
                    name,
                    attributes: group_attributes(group.Attributes),
                });
            }
        }
    }

    if let Some(buffer) = token_information(token, TokenPrivileges) {
        let privileges = &*(buffer.as_ptr() as *const TOKEN_PRIVILEGES);
        let first = privileges.Privileges.as_ptr();
        let room = (buffer.len() * 8).saturating_sub(first as usize - buffer.as_ptr() as usize)
            / size_of::<LUID_AND_ATTRIBUTES>();
        for index in 0..(privileges.PrivilegeCount as usize).min(room) {
            let privilege = &*first.add(index);
            let mut name = [0u16; 128];
            let mut length = name.len() as u32;
            if LookupPrivilegeNameW(null(), &privilege.Luid, name.as_mut_ptr(), &mut length) != 0 {
                out.privileges.push(Privilege {
                    name: wide_to_string(&name),
                    attributes: privilege_attributes(privilege.Attributes),
                });
            }
        }
    }

    let mut length = wide.len() as u32;
    if GetUserProfileDirectoryW(token, wide.as_mut_ptr(), &mut length) != 0 {
        let dir = wide_to_string(wide);
        if !dir.is_empty() {
            out.profile_dir = Some(dir);
        }
    }

    out
}

/// SAFETY: `sid` must point to a valid SID.
unsafe fn sid_string(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut text: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
        return None;
    }
    let mut length = 0usize;
    while *text.add(length) != 0 {
        length += 1;
    }
    let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
    LocalFree(text.cast());
    Some(out)
}

/// SAFETY: `sid` must point to a valid SID.
unsafe fn account_name(sid: PSID) -> Option<String> {
    let mut name = [0u16; 512];
    let mut domain = [0u16; 512];
    let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0i32;
    let found = LookupAccountSidW(
        null(),
        sid,
        name.as_mut_ptr(),
        &mut name_length,
        domain.as_mut_ptr(),
        &mut domain_length,
        &mut kind,
    );
    if found == 0 {
        return None;
    }
    let (name, domain) = (wide_to_string(&name), wide_to_string(&domain));
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// The mandatory integrity level, from the last part of its label SID.
///
/// SAFETY: `sid` must point to a valid SID.
unsafe fn integrity_level(sid: PSID) -> Option<&'static str> {
    if sid.is_null() {
        return None;
    }
    let count = GetSidSubAuthorityCount(sid);
    if count.is_null() || *count == 0 {
        return None;
    }
    let rid = GetSidSubAuthority(sid, u32::from(*count) - 1);
    if rid.is_null() {
        return None;
    }
    Some(integrity_name(*rid))
}

pub fn integrity_name(rid: u32) -> &'static str {
    match rid {
        0..=0x0fff => "untrusted",
        0x1000..=0x1fff => "low",
        0x2000..=0x20ff => "medium",
        0x2100..=0x2fff => "medium_plus",
        0x3000..=0x3fff => "high",
        0x4000..=0x4fff => "system",
        _ => "protected",
    }
}

pub fn group_attributes(attributes: u32) -> Vec<&'static str> {
    const FLAGS: [(u32, &str); 8] = [
        (0x0000_0001, "MANDATORY"),
        (0x0000_0002, "ENABLED_BY_DEFAULT"),
        (0x0000_0004, "ENABLED"),
        (0x0000_0008, "OWNER"),
        (0x0000_0010, "USE_FOR_DENY_ONLY"),
        (0x0000_0020, "INTEGRITY"),
        (0x0000_0040, "INTEGRITY_ENABLED"),
        (0x2000_0000, "RESOURCE"),
    ];
    let mut names: Vec<&str> = FLAGS
        .iter()
        .filter(|(bit, _)| attributes & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    // LOGON_ID is a two-bit value, not a single flag.
    if attributes & 0xC000_0000 == 0xC000_0000 {
        names.push("LOGON_ID");
    }
    names
}

pub fn privilege_attributes(attributes: u32) -> Vec<&'static str> {
    const FLAGS: [(u32, &str); 4] = [
        (0x0000_0001, "ENABLED_BY_DEFAULT"),
        (0x0000_0002, "ENABLED"),
        (0x0000_0004, "REMOVED"),
        (0x8000_0000, "USED_FOR_ACCESS"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| attributes & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_memory_held_is_found_and_is_no_less_than_what_is_held() {
        let held = vec![1u8; 8 * 1024 * 1024];
        let peak = peak_memory().unwrap();
        assert!(peak >= held.len() as u64, "{peak}");
    }

    #[test]
    fn filetimes_convert_to_unix_milliseconds() {
        // 2026-11-11T20:33:35.4368421Z as a FILETIME.
        let ticks = UNIX_EPOCH_AS_FILETIME + 1_794_429_215 * 10_000_000 + 4_368_421;
        let time = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        assert_eq!(filetime(&time), ticks);
        assert_eq!(
            (filetime(&time) - UNIX_EPOCH_AS_FILETIME) / 10_000,
            1_794_429_215_436
        );
    }

    #[test]
    fn a_command_line_split_in_place_keeps_its_arguments() {
        let split: Vec<u16> = "C:\\WINDOWS\\system32\\wbem\\wmiprvse.exe\0-secured\0-Embedding\0"
            .encode_utf16()
            .collect();
        assert_eq!(
            clean_command_line(&split),
            "C:\\WINDOWS\\system32\\wbem\\wmiprvse.exe -secured -Embedding"
        );
        let quoted: Vec<u16> = "\"C:\\Program Files\\a b\\x.exe\"  --flag "
            .encode_utf16()
            .collect();
        assert_eq!(
            clean_command_line(&quoted),
            "\"C:\\Program Files\\a b\\x.exe\"  --flag "
        );
    }

    #[test]
    fn wide_strings_stop_at_the_first_nul() {
        let text: Vec<u16> = "dwm.exe\0junk".encode_utf16().collect();
        assert_eq!(wide_to_string(&text), "dwm.exe");
        assert_eq!(wide_to_string(&[]), "");
    }

    #[test]
    fn integrity_levels_are_named_by_range() {
        assert_eq!(integrity_name(0x0000), "untrusted");
        assert_eq!(integrity_name(0x1000), "low");
        assert_eq!(integrity_name(0x2000), "medium"); // S-1-16-8192
        assert_eq!(integrity_name(0x2100), "medium_plus");
        assert_eq!(integrity_name(0x3000), "high"); // S-1-16-12288
        assert_eq!(integrity_name(0x4000), "system");
        assert_eq!(integrity_name(0x5000), "protected");
    }

    #[test]
    fn attribute_flags_are_named() {
        assert_eq!(
            group_attributes(0x7),
            vec!["MANDATORY", "ENABLED_BY_DEFAULT", "ENABLED"]
        );
        assert_eq!(group_attributes(0x10), vec!["USE_FOR_DENY_ONLY"]);
        assert_eq!(
            group_attributes(0x60),
            vec!["INTEGRITY", "INTEGRITY_ENABLED"]
        );
        assert_eq!(
            group_attributes(0xC000_0007),
            vec!["MANDATORY", "ENABLED_BY_DEFAULT", "ENABLED", "LOGON_ID"]
        );
        assert_eq!(
            privilege_attributes(0x3),
            vec!["ENABLED_BY_DEFAULT", "ENABLED"]
        );
        assert!(privilege_attributes(0).is_empty());
    }
}
