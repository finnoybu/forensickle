//! The little that other collectors need to know about a process.

use std::collections::HashMap;

pub struct Summary {
    pub name: String,
    pub path: Option<String>,
    /// The file to read for what is running, where it is not at `path`.
    pub image: Option<String>,
    pub command_line: Option<String>,
    pub parent_pid: Option<u32>,
    /// `DOMAIN\name` on Windows, the account name elsewhere.
    pub user: Option<String>,
}

impl Summary {
    /// The file to hash for what is running.
    pub fn file(&self) -> Option<&str> {
        self.image.as_deref().or(self.path.as_deref())
    }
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
                image: None,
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
        .filter(|(_, p)| is_process(p))
        .map(|(pid, p)| {
            (
                pid.as_u32(),
                Summary {
                    name: p.name().to_string_lossy().into_owned(),
                    path: p.exe().map(|e| e.display().to_string()),
                    image: running_file(pid.as_u32()).and_then(|file| file.image),
                    command_line: command_line(p.cmd()),
                    // The library gives no parent where the kernel's
                    // own is the parent, which the kernel numbers 0.
                    parent_pid: p
                        .parent()
                        .map(|parent| parent.as_u32())
                        .or((pid.as_u32() != 0).then_some(0)),
                    user: p.user_id().and_then(|id| snapshot.user_name(id)),
                },
            )
        })
        .collect()
}

/// Whether the library's entry is a process. On Linux it also gives an
/// entry to each further thread of a program, which is not one. The
/// kernel's own threads are: each has its own pid, as `ps` shows.
#[cfg(not(windows))]
pub fn is_process(p: &sysinfo::Process) -> bool {
    p.thread_kind() != Some(sysinfo::ThreadKind::Userland)
}

/// Where the file a process runs is now.
#[cfg(not(windows))]
#[derive(Debug, PartialEq)]
pub struct RunningFile {
    /// Where to read it, where that is not at the process's path.
    pub image: Option<String>,
    /// Whether it is still where the process was started from.
    pub on_disk: bool,
}

/// What Linux keeps of the file a process runs. The kernel holds it open
/// under `/proc` after it has been deleted, or replaced by another at the
/// same path, and for a process in a container, whose paths are not the
/// machine's: the file at the path would then be a different one.
#[cfg(target_os = "linux")]
pub fn running_file(pid: u32) -> Option<RunningFile> {
    use std::os::unix::fs::MetadataExt;

    let link = format!("/proc/{pid}/exe");
    let target = std::fs::read_link(&link).ok()?;
    let running = std::fs::metadata(&link).ok()?;
    let same = |path: std::path::PathBuf| {
        std::fs::metadata(path)
            .is_ok_and(|found| (found.dev(), found.ino()) == (running.dev(), running.ino()))
    };
    let below = target.strip_prefix("/").unwrap_or(&target);
    Some(RunningFile {
        image: (!same(target.clone())).then_some(link),
        on_disk: same(std::path::Path::new(&format!("/proc/{pid}/root")).join(below)),
    })
}

/// The number in what `/proc/<pid>/ns/mnt` points at, `mnt:[4026531841]`.
#[cfg(target_os = "linux")]
pub fn namespace_number(link: &str) -> Option<u64> {
    link.strip_prefix("mnt:[")?.strip_suffix(']')?.parse().ok()
}

/// The set of mounts a process sees, as the kernel numbers it. Another
/// user's process gives it only to root.
#[cfg(target_os = "linux")]
pub fn mount_namespace(pid: u32) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/{pid}/ns/mnt")).ok()?;
    namespace_number(link.to_str()?)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn mount_namespace(_pid: u32) -> Option<u64> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn running_file(_pid: u32) -> Option<RunningFile> {
    None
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
