//! The little that other collectors need to know about a process.

use std::collections::HashMap;

pub struct Summary {
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub parent_pid: Option<u32>,
    /// `DOMAIN\name` on Windows, the account name elsewhere.
    pub user: Option<String>,
}

/// pid -> what is worth knowing about its process, for every process.
pub fn summaries() -> HashMap<u32, Summary> {
    #[cfg(windows)]
    {
        windows_summaries()
    }
    #[cfg(not(windows))]
    {
        portable_summaries()
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_summaries() -> HashMap<u32, Summary> {
    crate::win::list(true)
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let summary = Summary {
                name: p.name,
                path: p.path,
                command_line: p.command_line,
                parent_pid: Some(p.parent_pid),
                user: p.token.and_then(|token| token.user),
            };
            (p.pid, summary)
        })
        .collect()
}

#[cfg(not(windows))]
fn portable_summaries() -> HashMap<u32, Summary> {
    let snapshot = Snapshot::take();
    snapshot
        .system
        .processes()
        .iter()
        .filter(|(_, p)| p.thread_kind().is_none())
        .map(|(pid, p)| {
            (
                pid.as_u32(),
                Summary {
                    name: p.name().to_string_lossy().into_owned(),
                    path: p.exe().map(|e| e.display().to_string()),
                    command_line: command_line(p.cmd()),
                    parent_pid: p.parent().map(|pid| pid.as_u32()),
                    user: p.user_id().and_then(|id| snapshot.user_name(id)),
                },
            )
        })
        .collect()
}

/// One snapshot of the process table through the cross-platform library.
#[cfg(not(windows))]
pub struct Snapshot {
    pub system: sysinfo::System,
    pub users: sysinfo::Users,
}

#[cfg(not(windows))]
impl Snapshot {
    pub fn take() -> Snapshot {
        let mut system = sysinfo::System::new();
        system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::everything(),
        );
        Snapshot {
            system,
            users: sysinfo::Users::new_with_refreshed_list(),
        }
    }

    /// The name of a user. The library's list leaves out accounts the
    /// system keeps for its own services, so one it does not have is
    /// looked up in the user database.
    pub fn user_name(&self, id: &sysinfo::Uid) -> Option<String> {
        if let Some(user) = self.users.get_user_by_id(id) {
            return Some(user.name().to_string());
        }
        name_of_user(**id)
    }
}

/// The arguments joined with spaces. Unix has no single command line string:
/// the arguments are all there is.
#[cfg(not(windows))]
pub fn command_line(args: &[std::ffi::OsString]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    Some(
        args.iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The name the user database has for a user's number.
#[cfg(not(windows))]
pub fn name_of_user(id: u32) -> Option<String> {
    let mut record = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut text = [0 as libc::c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the record and the text buffer are ours and their sizes
    // are given; `found` is set to the record or to null.
    let status = unsafe {
        libc::getpwuid_r(
            id,
            record.as_mut_ptr(),
            text.as_mut_ptr(),
            text.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() {
        return None;
    }
    // SAFETY: the call succeeded, so the record is filled in and its
    // name points at text, ended with a zero, inside the buffer.
    let name = unsafe { std::ffi::CStr::from_ptr((*found).pw_name) };
    Some(name.to_string_lossy().into_owned())
}
