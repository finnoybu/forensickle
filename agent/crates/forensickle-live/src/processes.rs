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
                    user: p
                        .user_id()
                        .and_then(|id| snapshot.users.get_user_by_id(id))
                        .map(|u| u.name().to_string()),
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
