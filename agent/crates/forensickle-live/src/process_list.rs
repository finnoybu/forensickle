//! Running processes.
//!
//! Entry fields:
//!   pid, name, path
//!   command_line              as the process was started, quoting included
//!   parent_pid, parent        parent process id, and its name if that
//!                             process is still the one that started this one
//!   user, user_id             owner as DOMAIN\name, and its SID (or uid)
//!   session_id
//!   created                   start time, UTC epoch ms
//!   terminated                exit time, UTC epoch ms, for a process that has
//!                             exited but is still listed because something
//!                             holds a handle to it; null while it runs
//!   state
//!   memory                    working set (resident memory), in bytes
//!   threads, handles
//!   cpu_time_ms               total CPU time; user_time_ms and
//!   user_time_ms              kernel_time_ms are its two parts
//!   kernel_time_ms
//!   bytes_read, bytes_write   total I/O transferred
//!   read_operations           number of I/O calls
//!   write_operations
//!   elevated                  whether the token is elevated
//!   integrity_level           untrusted, low, medium, medium_plus, high,
//!                             system or protected
//!   primary_group             SID of the token's primary group
//!   profile_dir               profile folder of the owning account
//!   groups                    [{sid, name, attributes}] from the token
//!   privileges                [{name, attributes}] from the token
//!   md5, sha1, sha256         of the executable, when it can be read
//!   signature_status          trusted or untrusted: whether Windows trusts
//!                             the executable's Authenticode signature
//!   signature_error           why not: no_signature, bad_digest, expired, ...
//!   signer_subject            the signing certificate's subject and issuer
//!   signer_issuer             names, and its serial number
//!   signer_serial
//!   signature_program_name    what the publisher called the program, and
//!   signature_publisher_link  the links it supplied
//!   signature_more_info_link
//!   signature_timestamp       when it was countersigned, UTC epoch ms
//!   signature_catalog         the catalog file that vouches for it, if any
//!
//! Fields a platform cannot supply are null. On macOS and Linux that is
//! everything from `handles` down to `privileges` except the totals, and
//! every signature field; `created` has one-second resolution.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::exe::{self, Facts};
use crate::{LiveCollector, LiveError};

pub struct ProcessList;

#[derive(Default)]
struct Entry {
    pid: u32,
    name: String,
    path: Option<String>,
    command_line: Option<String>,
    parent_pid: Option<u32>,
    parent: Option<String>,
    user: Option<String>,
    user_id: Option<String>,
    session_id: Option<u32>,
    created: Option<i64>,
    terminated: Option<i64>,
    state: Option<String>,
    memory: Option<u64>,
    threads: Option<u32>,
    handles: Option<u32>,
    cpu_time_ms: Option<u64>,
    user_time_ms: Option<u64>,
    kernel_time_ms: Option<u64>,
    bytes_read: Option<u64>,
    bytes_write: Option<u64>,
    read_operations: Option<u64>,
    write_operations: Option<u64>,
    elevated: Option<bool>,
    integrity_level: Option<&'static str>,
    primary_group: Option<String>,
    profile_dir: Option<String>,
    groups: Option<Value>,
    privileges: Option<Value>,
}

impl Entry {
    fn into_value(self, facts: &Facts) -> Value {
        let mut entry = json!({
            "pid": self.pid,
            "name": self.name,
            "path": self.path,
            "command_line": self.command_line,
            "parent_pid": self.parent_pid,
            "parent": self.parent,
            "user": self.user,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "created": self.created,
            "terminated": self.terminated,
            "state": self.state,
            "memory": self.memory,
            "threads": self.threads,
            "handles": self.handles,
            "cpu_time_ms": self.cpu_time_ms,
            "user_time_ms": self.user_time_ms,
            "kernel_time_ms": self.kernel_time_ms,
            "bytes_read": self.bytes_read,
            "bytes_write": self.bytes_write,
            "read_operations": self.read_operations,
            "write_operations": self.write_operations,
            "elevated": self.elevated,
            "integrity_level": self.integrity_level,
            "primary_group": self.primary_group,
            "profile_dir": self.profile_dir,
            "groups": self.groups,
            "privileges": self.privileges,
        });
        if let Value::Object(object) = &mut entry {
            facts.write(object, "");
        }
        entry
    }
}

impl LiveCollector for ProcessList {
    fn artifact_id(&self) -> &'static str {
        "process_list"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "pid",
            "name",
            "path",
            "command_line",
            "parent_pid",
            "parent",
            "user",
            "user_id",
            "session_id",
            "created",
            "terminated",
            "state",
            "memory",
            "threads",
            "handles",
            "cpu_time_ms",
            "user_time_ms",
            "kernel_time_ms",
            "bytes_read",
            "bytes_write",
            "read_operations",
            "write_operations",
            "elevated",
            "integrity_level",
            "primary_group",
            "profile_dir",
            "groups",
            "privileges",
            "md5",
            "sha1",
            "sha256",
            "signature_status",
            "signature_error",
            "signer_subject",
            "signer_issuer",
            "signer_serial",
            "signature_program_name",
            "signature_publisher_link",
            "signature_more_info_link",
            "signature_timestamp",
            "signature_catalog",
        ]
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = gather()?;
        entries.sort_by_key(|e| e.pid);
        // Many processes share one executable; hash and verify each file once.
        let facts = exe::examine(entries.iter().filter_map(|e| e.path.as_deref()));
        let unknown = Facts::default();
        Ok(entries
            .into_iter()
            .map(|entry| {
                let facts = entry
                    .path
                    .as_deref()
                    .and_then(|p| facts.get(p))
                    .unwrap_or(&unknown);
                entry.into_value(facts)
            })
            .collect())
    }
}

fn gather() -> Result<Vec<Entry>, LiveError> {
    #[cfg(windows)]
    {
        gather_windows()
    }
    #[cfg(not(windows))]
    {
        gather_portable()
    }
}

/// Whether the process now holding `parent_pid` is the one that started
/// `child_pid`. Process ids are reused: a "parent" that started after its
/// child is a different process that inherited the number.
///
/// The Windows kernel processes (0 and 4) are the exception. They never
/// exit, so their ids are never reused, and Windows records System's own
/// start a moment after the first processes it creates.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_parent(
    parent_pid: u32,
    child_pid: u32,
    parent_started: Option<i64>,
    child_started: Option<i64>,
) -> bool {
    if parent_pid == child_pid {
        return false;
    }
    if parent_pid == 0 || parent_pid == 4 {
        return true;
    }
    match (parent_started, child_started) {
        (Some(parent), Some(child)) => parent <= child,
        _ => true,
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
fn gather_windows() -> Result<Vec<Entry>, LiveError> {
    let processes = crate::win::list(true)
        .map_err(|e| LiveError::Failed(format!("could not list processes: {e}")))?;
    // pid -> (name, start time), to name each parent.
    let known: std::collections::HashMap<u32, (String, Option<i64>)> = processes
        .iter()
        .map(|p| (p.pid, (p.name.clone(), p.created)))
        .collect();

    Ok(processes
        .into_iter()
        .map(|p| {
            let parent = known.get(&p.parent_pid).and_then(|(name, started)| {
                is_parent(p.parent_pid, p.pid, *started, p.created).then(|| name.clone())
            });
            let token = p.token.unwrap_or_default();
            let has_token = token.sid.is_some();
            Entry {
                pid: p.pid,
                name: p.name,
                path: p.path,
                command_line: p.command_line,
                parent_pid: Some(p.parent_pid),
                parent,
                user: token.user,
                user_id: token.sid,
                session_id: p.session_id,
                created: p.created,
                terminated: p.terminated,
                state: Some("running".to_string()),
                memory: p.memory,
                threads: Some(p.threads),
                handles: p.handles,
                cpu_time_ms: p.user_time_ms.zip(p.kernel_time_ms).map(|(u, k)| u + k),
                user_time_ms: p.user_time_ms,
                kernel_time_ms: p.kernel_time_ms,
                bytes_read: p.bytes_read,
                bytes_write: p.bytes_write,
                read_operations: p.read_operations,
                write_operations: p.write_operations,
                elevated: token.elevated,
                integrity_level: token.integrity_level,
                primary_group: token.primary_group,
                profile_dir: token.profile_dir,
                groups: has_token.then(|| {
                    token
                        .groups
                        .iter()
                        .map(|g| json!({"sid": g.sid, "name": g.name, "attributes": g.attributes}))
                        .collect()
                }),
                privileges: has_token.then(|| {
                    token
                        .privileges
                        .iter()
                        .map(|p| json!({"name": p.name, "attributes": p.attributes}))
                        .collect()
                }),
            }
        })
        .collect())
}

/// How many threads a process has, where the process library does not
/// say. On macOS it lists a process's threads for no process, so the
/// kernel is asked. It answers for the caller's own processes, and for
/// every process when the caller is root.
#[cfg(target_os = "macos")]
fn thread_count(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: the buffer is one `proc_taskinfo` and `size` is its size, so
    // the kernel writes no further than it.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: the kernel filled the whole structure.
    let info = unsafe { info.assume_init() };
    u32::try_from(info.pti_threadnum).ok()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn thread_count(_pid: u32) -> Option<u32> {
    None
}

#[cfg(not(windows))]
fn gather_portable() -> Result<Vec<Entry>, LiveError> {
    use crate::processes::{command_line, Snapshot};

    let snapshot = Snapshot::take();
    Ok(snapshot
        .system
        .processes()
        .values()
        // On Linux every thread is listed as a process; keep real ones.
        .filter(|p| p.thread_kind().is_none())
        .map(|p| {
            let disk = p.disk_usage();
            Entry {
                pid: p.pid().as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                path: p.exe().map(|e| e.display().to_string()),
                command_line: command_line(p.cmd()),
                parent_pid: p.parent().map(|pid| pid.as_u32()),
                parent: p
                    .parent()
                    .and_then(|pid| snapshot.system.process(pid))
                    .map(|parent| parent.name().to_string_lossy().into_owned()),
                user: p
                    .user_id()
                    .and_then(|id| snapshot.users.get_user_by_id(id))
                    .map(|u| u.name().to_string()),
                user_id: p.user_id().map(|id| id.to_string()),
                session_id: p.session_id().map(|pid| pid.as_u32()),
                created: (p.start_time() > 0).then(|| p.start_time() as i64 * 1000),
                terminated: None,
                state: Some(p.status().to_string().to_lowercase()),
                memory: Some(p.memory()),
                threads: p
                    .tasks()
                    .map(|tasks| tasks.len() as u32 + 1)
                    .or_else(|| thread_count(p.pid().as_u32())),
                cpu_time_ms: Some(p.accumulated_cpu_time()),
                bytes_read: Some(disk.total_read_bytes),
                bytes_write: Some(disk.total_written_bytes),
                ..Entry::default()
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reused_pid_is_not_a_parent_but_the_kernel_processes_always_are() {
        assert!(is_parent(900, 901, Some(1_000), Some(2_000)));
        assert!(!is_parent(900, 901, Some(3_000), Some(2_000)), "pid reused");
        assert!(is_parent(900, 901, None, Some(2_000)));
        assert!(
            !is_parent(0, 0, None, None),
            "the idle process is its own parent"
        );
        // System's recorded start is later than Registry's.
        assert!(is_parent(
            4,
            280,
            Some(1_794_429_215_436),
            Some(1_794_429_213_573)
        ));
        assert!(is_parent(0, 4, None, Some(1_794_429_215_436)));
    }

    #[test]
    fn the_running_test_process_is_listed_with_its_executable_hashed() {
        let entries = ProcessList.collect().unwrap();
        forensickle_parsers::assert_declared_fields("process_list", ProcessList.fields(), &entries);
        let me = std::process::id();
        let own = entries
            .iter()
            .find(|e| e["pid"] == me)
            .expect("the test process is in the process list");

        let exe = std::env::current_exe().unwrap();
        // Windows reports the path as the volume has it; the test may have
        // been started from a prompt that wrote the drive letter otherwise.
        let reported = own["path"].as_str().unwrap_or_default();
        if cfg!(windows) {
            assert!(
                reported.eq_ignore_ascii_case(&exe.display().to_string()),
                "{reported}"
            );
        } else {
            assert_eq!(reported, exe.display().to_string());
        }
        assert_eq!(
            own["sha256"],
            forensickle_core::hash::hash_file(&exe).unwrap().0
        );
        assert_eq!(own["md5"].as_str().unwrap().len(), 32);
        assert_eq!(own["sha1"].as_str().unwrap().len(), 40);
        assert!(own["command_line"].as_str().is_some_and(|c| !c.is_empty()));
        assert!(own["created"].as_i64().unwrap() > 1_600_000_000_000);
        assert!(own["parent_pid"].as_u64().is_some());
        assert!(own["memory"].as_u64().unwrap() > 0);
        assert!(own["threads"].as_u64().unwrap() >= 1);
        assert!(own["user_id"].as_str().is_some());
    }

    /// Only Windows can supply these; this is what a Windows build must show.
    #[cfg(windows)]
    #[test]
    fn windows_reports_token_and_accounting_details_for_this_process() {
        let entries = ProcessList.collect().unwrap();
        let me = std::process::id();
        let own = entries.iter().find(|e| e["pid"] == me).unwrap();
        assert!(
            own["user"].as_str().unwrap().contains('\\'),
            "owner is DOMAIN\\name"
        );
        assert!(own["user_id"].as_str().unwrap().starts_with("S-1-"));
        assert!(own["elevated"].is_boolean());
        assert!(own["integrity_level"].is_string());
        assert!(own["handles"].as_u64().unwrap() > 0);
        assert!(!own["groups"].as_array().unwrap().is_empty());
        assert!(own["privileges"].is_array());
        assert!(own["primary_group"].as_str().unwrap().starts_with("S-1-"));
        assert!(own["user_time_ms"].is_u64() && own["kernel_time_ms"].is_u64());
        assert!(own["read_operations"].is_u64());
        let system = entries
            .iter()
            .find(|e| e["pid"] == 4)
            .expect("the System process");
        assert_eq!(system["parent_pid"], 0);

        assert!(
            own["signature_status"].is_string(),
            "every executable gets a verdict"
        );
        let signed = entries
            .iter()
            .filter(|e| e["signature_status"] == "trusted")
            .count();
        assert!(
            signed > 10,
            "Windows' own processes are signed; found {signed} trusted"
        );
        // services.exe is a protected process: only an elevated caller can
        // read its path, and without a path there is nothing to verify. The
        // agent itself never collects unelevated; a developer running the
        // tests from an ordinary prompt gets the checks above only.
        if forensickle_core::privilege::is_elevated() != Some(true) {
            eprintln!("not elevated: skipping the check on services.exe");
            return;
        }
        let services = entries
            .iter()
            .find(|e| {
                e["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case("services.exe"))
            })
            .expect("services.exe is always running");
        assert_eq!(services["signature_status"], "trusted");
        assert!(services["signer_subject"]
            .as_str()
            .unwrap()
            .contains("Microsoft"));
    }

    #[test]
    fn pids_are_unique_and_sorted() {
        let entries = ProcessList.collect().unwrap();
        let pids: Vec<u64> = entries.iter().map(|e| e["pid"].as_u64().unwrap()).collect();
        assert!(
            pids.windows(2).all(|w| w[0] < w[1]),
            "threads must not appear as processes"
        );
    }
}
