//! Every handle every process has open, as the kernel lists them.
//!
//! `NtQuerySystemInformation` gives the whole table at once: for each
//! handle the process that holds it, its number, the access it grants and
//! the kind of object, as a number. It does not say what the object is.
//!
//! To learn that, the handle is copied into this process for a moment and
//! the copy asked for its kind and its name. Copying a handle changes
//! nothing about the object or the process it came from, and each copy is
//! closed as soon as it has answered. A process Windows protects (the
//! login process, anti-malware) does not allow it: its handles are listed
//! with their kind and no name.
//!
//! Asking a file for its name can wait forever, when the file is a pipe
//! someone is waiting on. So files are asked on a thread of their own with
//! a short wait. A thread that does not answer is left where it is and
//! another started, up to a limit, after which files go unnamed.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use windows_sys::Wdk::Foundation::NtQueryObject;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, LUID, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessIdOfThread, GetThreadId,
    OpenProcess, OpenProcessToken,
};

use crate::handles::Found;

const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;
const OBJECT_NAME_INFORMATION: i32 = 1;
const OBJECT_TYPE_INFORMATION: i32 = 2;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const PROCESS_DUP_HANDLE: u32 = 0x0040;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

/// How long a file is given to say its name.
const WAIT: Duration = Duration::from_millis(50);
/// How many threads may be left waiting on files that never answer.
const MOST_STUCK: usize = 200;

/// One row of the kernel's table.
#[repr(C)]
#[derive(Clone, Copy)]
struct Row {
    object: *mut c_void,
    process: usize,
    handle: usize,
    access: u32,
    back_trace: u16,
    kind: u16,
    attributes: u32,
    reserved: u32,
}

/// A handle closed when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was opened or copied by this module and is
        // closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Lets this process open processes that belong to the system, which an
/// administrator may do and must ask for. Nothing else is changed, and
/// failing only means fewer handles are named.
pub(crate) fn allow_debug() {
    let name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
    // SAFETY: every pointer is to a live local; the token is closed by
    // `Owned`.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return;
        }
        let token = Owned(token);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) == 0 {
            return;
        }
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(token.0, 0, &wanted, 0, null_mut(), null_mut());
    }
}

/// The kernel's table of handles.
fn table() -> std::io::Result<Vec<Row>> {
    let mut size = 4 * 1024 * 1024usize;
    loop {
        // Whole words, so that the rows in it are aligned.
        let mut buffer = vec![0usize; size / size_of::<usize>()];
        let mut needed = 0u32;
        // SAFETY: the buffer is live and passed with its size in bytes.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * size_of::<usize>()) as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && size < 1024 * 1024 * 1024 {
            // The table grows between asking and being told how big it is.
            size = (needed as usize).max(size) * 2;
            continue;
        }
        if status < 0 {
            return Err(std::io::Error::other(format!(
                "Windows refused its table of handles (status 0x{:08X})",
                status as u32
            )));
        }
        // A count, a reserved word, then the rows.
        let count = buffer[0].min((buffer.len() - 2) * size_of::<usize>() / size_of::<Row>());
        // SAFETY: `count` rows lie after the two leading words, inside the
        // buffer, which is aligned for them.
        let rows = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().add(2).cast::<Row>(), count).to_vec()
        };
        return Ok(rows);
    }
}

/// What `NtQueryObject` says of a handle: its kind, or its name. Both
/// answers begin with a counted string.
fn ask(handle: HANDLE, what: i32) -> Option<String> {
    let mut buffer = vec![0u64; 512];
    for _ in 0..2 {
        let mut needed = 0u32;
        // SAFETY: the buffer is live, aligned, and passed with its size.
        let status = unsafe {
            NtQueryObject(
                handle,
                what,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        if status >= 0 {
            // SAFETY: on success the buffer begins with a UNICODE_STRING
            // whose text, if any, lies in the same buffer.
            unsafe {
                let text = &*buffer.as_ptr().cast::<UNICODE_STRING>();
                if text.Buffer.is_null() || text.Length == 0 {
                    return None;
                }
                let units = std::slice::from_raw_parts(text.Buffer, text.Length as usize / 2);
                return Some(String::from_utf16_lossy(units));
            }
        }
        if (needed as usize) <= buffer.len() * 8 {
            return None;
        }
        buffer = vec![0u64; needed as usize / 8 + 1];
    }
    None
}

/// The name of every kind of object, by Windows' number for it. Handles
/// that cannot be copied are still of a kind, and this is where its name
/// comes from.
///
/// Windows answers with a count, then for each kind a fixed record
/// followed by its name, each starting on a whole word.
fn all_kinds() -> HashMap<u16, String> {
    const OBJECT_TYPES_INFORMATION: i32 = 3;
    /// The fixed part of each record, and where in it the number is.
    const RECORD: usize = 0x68;
    const INDEX_AT: usize = 90;
    let mut kinds = HashMap::new();
    let mut buffer = vec![0u64; 16 * 1024];
    let mut filled = false;
    for _ in 0..4 {
        let mut needed = 0u32;
        // SAFETY: the buffer is live, aligned, and passed with its size.
        // This question is asked of no handle in particular.
        let status = unsafe {
            NtQueryObject(
                null_mut(),
                OBJECT_TYPES_INFORMATION,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        if status >= 0 {
            filled = true;
            break;
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return kinds;
        }
        buffer = vec![0u64; (needed as usize).max(buffer.len() * 8) / 8 * 2];
    }
    if !filled {
        return kinds;
    }
    let bytes = buffer.len() * 8;
    let base = buffer.as_ptr().cast::<u8>();
    let count = buffer[0] as u32 as usize;
    let mut at = 8usize;
    for _ in 0..count {
        if at + RECORD > bytes {
            break;
        }
        // SAFETY: `at + RECORD` lies inside the buffer and `at` is a
        // multiple of eight, so the record's leading string is readable
        // and aligned. Its text is checked to lie inside the buffer too.
        unsafe {
            let name = &*base.add(at).cast::<UNICODE_STRING>();
            let index = u16::from(*base.add(at + INDEX_AT));
            let start = (name.Buffer as usize).wrapping_sub(base as usize);
            if !name.Buffer.is_null() && start < bytes && start + name.Length as usize <= bytes {
                let units = std::slice::from_raw_parts(name.Buffer, name.Length as usize / 2);
                kinds.insert(index, String::from_utf16_lossy(units));
            }
            at = (at + RECORD + name.MaximumLength as usize).div_ceil(8) * 8;
        }
    }
    kinds
}

/// A thread that asks files for their names, so that one that never
/// answers holds up only itself.
struct Asker {
    ask: Sender<usize>,
    answer: Receiver<Option<String>>,
}

impl Asker {
    fn start() -> Option<Asker> {
        let (ask_tx, ask_rx) = channel::<usize>();
        let (answer_tx, answer_rx) = channel();
        std::thread::Builder::new()
            .name("handle names".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                for handle in ask_rx {
                    let name = ask(handle as HANDLE, OBJECT_NAME_INFORMATION);
                    if answer_tx.send(name).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Asker {
            ask: ask_tx,
            answer: answer_rx,
        })
    }
}

pub fn handles() -> std::io::Result<Vec<Found>> {
    allow_debug();
    let rows = table()?;
    // SAFETY: no arguments; cannot fail.
    let (me, own) = unsafe { (GetCurrentProcess(), GetCurrentProcessId()) };

    let mut kinds: HashMap<u16, String> = HashMap::new();
    let mut processes: HashMap<usize, Option<Owned>> = HashMap::new();
    let mut asker = Asker::start();
    let mut stuck = 0usize;
    let mut out = Vec::with_capacity(rows.len());

    for row in &rows {
        // This process's own handles are what it opened to do this.
        if row.process == own as usize {
            continue;
        }
        let mut found = Found {
            pid: row.process as u32,
            handle: row.handle as u64,
            object: row.object as u64,
            access: row.access,
            attributes: row.attributes,
            kind_index: row.kind,
            ..Found::default()
        };
        let process = processes.entry(row.process).or_insert_with(|| {
            // SAFETY: plain arguments; a null result is checked.
            let handle = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, row.process as u32) };
            (!handle.is_null()).then_some(Owned(handle))
        });
        let Some(process) = process else {
            found.note = Some("the process does not allow its handles to be looked at");
            out.push(found);
            continue;
        };
        let mut copy: HANDLE = null_mut();
        // SAFETY: both process handles are live; `copy` receives a handle
        // this process owns, closed by `Owned` below.
        let copied = unsafe {
            DuplicateHandle(
                process.0,
                row.handle as HANDLE,
                me,
                &mut copy,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if copied == 0 || copy.is_null() {
            found.note = Some("this kind of handle cannot be looked at from outside");
            out.push(found);
            continue;
        }
        let copy = Owned(copy);
        let kind = match kinds.get(&row.kind) {
            Some(kind) => Some(kind.clone()),
            None => {
                let kind = ask(copy.0, OBJECT_TYPE_INFORMATION);
                if let Some(kind) = &kind {
                    kinds.insert(row.kind, kind.clone());
                }
                kind
            }
        };
        match kind.as_deref() {
            Some("File") => match &asker {
                Some(worker) if worker.ask.send(copy.0 as usize).is_ok() => {
                    match worker.answer.recv_timeout(WAIT) {
                        Ok(name) => found.name = name,
                        Err(RecvTimeoutError::Timeout) => {
                            found.note = Some(
                                "its name was not given in time: a pipe someone is waiting on",
                            );
                            // The thread is still using the copy, so the
                            // copy is left open with it.
                            std::mem::forget(copy);
                            stuck += 1;
                            asker = (stuck < MOST_STUCK).then(Asker::start).flatten();
                            found.kind = kind;
                            out.push(found);
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => asker = Asker::start(),
                    }
                }
                _ => found.note = Some("too many files did not answer, so no more were asked"),
            },
            Some("Process") => {
                found.target_pid = target(
                    process.0,
                    row.handle,
                    me,
                    &copy,
                    |handle| {
                        // SAFETY: a live handle; zero means it would not say.
                        unsafe { GetProcessId(handle) }
                    },
                    PROCESS_QUERY_LIMITED_INFORMATION,
                );
            }
            Some("Thread") => {
                let ask_thread = |call: unsafe extern "system" fn(HANDLE) -> u32| {
                    target(
                        process.0,
                        row.handle,
                        me,
                        &copy,
                        |handle| {
                            // SAFETY: a live handle; zero means it would not say.
                            unsafe { call(handle) }
                        },
                        THREAD_QUERY_LIMITED_INFORMATION,
                    )
                };
                found.target_pid = ask_thread(GetProcessIdOfThread);
                found.target_tid = ask_thread(GetThreadId);
            }
            // A handle whose kind is not known might be a file, and a file
            // is not asked for its name on this thread.
            None => {}
            Some(_) => found.name = ask(copy.0, OBJECT_NAME_INFORMATION),
        }
        found.kind = kind;
        out.push(found);
    }
    // A handle that could not be copied is still of a kind: one met on
    // another handle, or failing that one from Windows' list of kinds. The
    // list is only trusted if it agrees with every kind learned by asking.
    let listed = all_kinds();
    let agrees = kinds
        .iter()
        .all(|(index, kind)| listed.get(index).is_none_or(|name| name == kind));
    for found in &mut out {
        if found.kind.is_none() {
            found.kind = kinds
                .get(&found.kind_index)
                .or_else(|| listed.get(&found.kind_index).filter(|_| agrees))
                .cloned();
        }
    }
    Ok(out)
}

/// Which process or thread a handle is to. The copy already made may not
/// carry the right to ask, so a second copy that asks for only that right
/// is tried.
fn target(
    process: HANDLE,
    handle: usize,
    me: HANDLE,
    copy: &Owned,
    id: impl Fn(HANDLE) -> u32,
    right: u32,
) -> Option<u32> {
    let found = id(copy.0);
    if found != 0 {
        return Some(found);
    }
    let mut again: HANDLE = null_mut();
    // SAFETY: as for the first copy; closed by `Owned`.
    let copied = unsafe { DuplicateHandle(process, handle as HANDLE, me, &mut again, right, 0, 0) };
    if copied == 0 || again.is_null() {
        return None;
    }
    let again = Owned(again);
    Some(id(again.0)).filter(|id| *id != 0)
}
