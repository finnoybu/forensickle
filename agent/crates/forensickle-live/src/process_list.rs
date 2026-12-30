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
//!   working_directory         the folder the process is working in, and
//!   root_directory            the one it has as its root
//!   group_id                  the group it runs as, and the user and group
//!   effective_user_id         its rights are those of, where they are not
//!   effective_group_id        the ones it runs as; saved_user_id and
//!   saved_user_id             saved_group_id are the ones it may go back to
//!   saved_group_id
//!   process_group             the group of processes it was started in
//!   nice                      how far it gives way to other processes
//!   virtual_memory            the address space it has, and wired_memory
//!   wired_memory              what of its memory may not be paged out,
//!                             in bytes
//!   translated                whether it runs through Rosetta
//!   cpu_type                  what kind of processor it was built for:
//!   cpu_subtype               arm64, x86_64; and the kernel's number for
//!                             which of that kind
//!   on_disk                   whether its executable is still where it
//!                             was run from. On Linux, false too where
//!                             another file has taken its place
//!   mount_namespace           on Linux, the number of the set of mounts the
//!   host_mount_namespace      process sees, and whether it is the one the
//!                             machine's first process has. Where it is
//!                             not (a container, a snap, a sandbox, a
//!                             service systemd gives a view of its own)
//!                             the process's paths are its own: the file
//!                             at `path` on the machine may be another
//!   unique_id                 a number macOS gives a process and never gives
//!   parent_unique_id          another, as it does a pid; and its parent's
//!   executable_uuid           the identifier built into its executable
//!   md5, sha1, sha256         of the executable, when it can be read. On
//!                             Linux, of the file that is running, though
//!                             it has been deleted or is in a container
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
//! every signature field; on macOS `handles` is given too, as the count
//! of files, sockets, pipes and the like the kernel says the process has
//! open, which `open_files` lists one by one; on Linux `created` has one-second resolution, `name`
//! is cut at 15 characters by the kernel, and the kernel's own threads are
//! listed, with no path or command line. On Windows
//! it is everything from `working_directory` down to `host_mount_namespace`. On macOS
//! `path` is the file the kernel is running, with any link in the path
//! the process was started by followed; the two parts of the processor
//! time, and what follows `saved_user_id`, are macOS's alone, and the
//! kernel gives them for another user's process only to root.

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
    /// The file to hash, where it is not the one at `path`.
    image: Option<String>,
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
    working_directory: Option<String>,
    root_directory: Option<String>,
    group_id: Option<String>,
    effective_user_id: Option<String>,
    effective_group_id: Option<String>,
    saved_user_id: Option<String>,
    saved_group_id: Option<String>,
    process_group: Option<u32>,
    nice: Option<i32>,
    virtual_memory: Option<u64>,
    translated: Option<bool>,
    cpu_type: Option<String>,
    on_disk: Option<bool>,
    unique_id: Option<u64>,
    parent_unique_id: Option<u64>,
    executable_uuid: Option<String>,
    cpu_subtype: Option<i32>,
    wired_memory: Option<u64>,
    mount_namespace: Option<u64>,
    host_mount_namespace: Option<bool>,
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
            // Added one at a time: the list above is as long as one may be.
            object.insert("working_directory".into(), json!(self.working_directory));
            object.insert("root_directory".into(), json!(self.root_directory));
            object.insert("group_id".into(), json!(self.group_id));
            object.insert("effective_user_id".into(), json!(self.effective_user_id));
            object.insert("effective_group_id".into(), json!(self.effective_group_id));
            object.insert("saved_user_id".into(), json!(self.saved_user_id));
            object.insert("saved_group_id".into(), json!(self.saved_group_id));
            object.insert("process_group".into(), json!(self.process_group));
            object.insert("nice".into(), json!(self.nice));
            object.insert("virtual_memory".into(), json!(self.virtual_memory));
            object.insert("translated".into(), json!(self.translated));
            object.insert("cpu_type".into(), json!(self.cpu_type));
            object.insert("on_disk".into(), json!(self.on_disk));
            object.insert("unique_id".into(), json!(self.unique_id));
            object.insert("parent_unique_id".into(), json!(self.parent_unique_id));
            object.insert("executable_uuid".into(), json!(self.executable_uuid));
            object.insert("cpu_subtype".into(), json!(self.cpu_subtype));
            object.insert("wired_memory".into(), json!(self.wired_memory));
            object.insert("mount_namespace".into(), json!(self.mount_namespace));
            object.insert(
                "host_mount_namespace".into(),
                json!(self.host_mount_namespace),
            );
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
            "working_directory",
            "root_directory",
            "group_id",
            "effective_user_id",
            "effective_group_id",
            "saved_user_id",
            "saved_group_id",
            "process_group",
            "nice",
            "virtual_memory",
            "translated",
            "cpu_type",
            "on_disk",
            "unique_id",
            "parent_unique_id",
            "executable_uuid",
            "cpu_subtype",
            "wired_memory",
            "mount_namespace",
            "host_mount_namespace",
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
        let facts = exe::examine(
            entries
                .iter()
                .filter_map(|e| e.image.as_deref().or(e.path.as_deref())),
        );
        let unknown = Facts::default();
        Ok(entries
            .into_iter()
            .map(|entry| {
                let facts = entry
                    .image
                    .as_deref()
                    .or(entry.path.as_deref())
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
                // What macOS and Linux alone have.
                ..Entry::default()
            }
        })
        .collect())
}

/// What the kernel says of a process that the process library does not.
/// Every part is `None` where the kernel does not answer: on macOS it
/// answers for the caller's own processes, and for every process when
/// the caller is root. On Linux nothing is asked.
#[cfg(not(windows))]
#[derive(Default)]
struct Native {
    path: Option<String>,
    threads: Option<u32>,
    /// How many things the process has open, as the kernel counts them.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    handles: Option<u32>,
    user_time_ms: Option<u64>,
    kernel_time_ms: Option<u64>,
    process_group: Option<u32>,
    nice: Option<i32>,
    saved_user_id: Option<String>,
    saved_group_id: Option<String>,
    translated: Option<bool>,
    cpu_type: Option<String>,
    unique_id: Option<u64>,
    parent_unique_id: Option<u64>,
    executable_uuid: Option<String>,
    cpu_subtype: Option<i32>,
    wired_memory: Option<u64>,
    /// Asked for only where the library did not give them.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    working_directory: Option<String>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    root_directory: Option<String>,
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn native(_pid: u32) -> Native {
    Native::default()
}

/// One of the kernel's fixed-size answers about a process.
#[cfg(target_os = "macos")]
fn pid_info<T>(pid: u32, flavor: libc::c_int) -> Option<T> {
    let mut info = std::mem::MaybeUninit::<T>::zeroed();
    let size = std::mem::size_of::<T>() as libc::c_int;
    // SAFETY: the buffer is one `T` and `size` is its size, so the kernel
    // writes no further than it.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            flavor,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // SAFETY: the kernel filled the whole structure, which is plain
    // numbers and so has no value that is not one.
    (written == size).then(|| unsafe { info.assume_init() })
}

/// The kernel's name for a kind of processor.
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn cpu_type_name(kind: i32) -> String {
    match kind {
        7 => "i386".into(),
        0x0100_0007 => "x86_64".into(),
        12 => "arm".into(),
        0x0100_000c => "arm64".into(),
        0x0200_000c => "arm64_32".into(),
        other => other.to_string(),
    }
}

#[cfg(target_os = "macos")]
fn native(pid: u32) -> Native {
    /// What `PROC_PIDARCHINFO` fills in.
    #[repr(C)]
    struct ArchInfo {
        cpu_type: i32,
        cpu_subtype: i32,
    }
    /// How the clock's ticks become nanoseconds.
    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut Timebase) -> libc::c_int;
    }
    const PROC_PIDARCHINFO: libc::c_int = 19;
    /// What `PROC_PIDUNIQIDENTIFIERINFO` fills in.
    #[repr(C)]
    struct UniqueInfo {
        uuid: [u8; 16],
        unique_id: u64,
        parent_unique_id: u64,
        id_version: i32,
        reserved: [u32; 5],
    }
    const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;
    /// Set on a process that runs through Rosetta.
    const P_TRANSLATED: u32 = 0x0002_0000;

    let mut found = Native::default();
    let mut path = [0u8; 4096];
    // SAFETY: the buffer's own length is given, and the kernel writes no
    // more than that.
    let length = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            path.as_mut_ptr().cast(),
            path.len() as u32,
        )
    };
    if let Some(path) = usize::try_from(length)
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| path.get(..n))
    {
        found.path = Some(String::from_utf8_lossy(path).into_owned());
    }
    if let Some(task) = pid_info::<libc::proc_taskinfo>(pid, libc::PROC_PIDTASKINFO) {
        // Processor time is counted in the clock's own ticks.
        let mut base = Timebase { numer: 0, denom: 0 };
        // SAFETY: the structure is the one the call fills in.
        unsafe { mach_timebase_info(&mut base) };
        let ms = |ticks: u64| {
            (base.denom != 0).then(|| {
                (u128::from(ticks) * u128::from(base.numer) / u128::from(base.denom) / 1_000_000)
                    as u64
            })
        };
        found.threads = u32::try_from(task.pti_threadnum).ok();
        found.user_time_ms = ms(task.pti_total_user);
        found.kernel_time_ms = ms(task.pti_total_system);
    }
    if let Some(bsd) = pid_info::<libc::proc_bsdinfo>(pid, libc::PROC_PIDTBSDINFO) {
        found.process_group = Some(bsd.pbi_pgid);
        found.handles = Some(bsd.pbi_nfiles);
        found.nice = Some(bsd.pbi_nice);
        found.saved_user_id = Some(bsd.pbi_svuid.to_string());
        found.saved_group_id = Some(bsd.pbi_svgid.to_string());
        found.translated = Some(bsd.pbi_flags & P_TRANSLATED != 0);
    }
    if let Some(unique) = pid_info::<UniqueInfo>(pid, PROC_PIDUNIQIDENTIFIERINFO) {
        found.unique_id = Some(unique.unique_id);
        found.parent_unique_id = Some(unique.parent_unique_id);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        let id = &unique.uuid;
        found.executable_uuid = id.iter().any(|byte| *byte != 0).then(|| {
            format!(
                "{}-{}-{}-{}-{}",
                hex(&id[..4]),
                hex(&id[4..6]),
                hex(&id[6..8]),
                hex(&id[8..10]),
                hex(&id[10..])
            )
        });
    }
    if let Some(arch) = pid_info::<ArchInfo>(pid, PROC_PIDARCHINFO) {
        found.cpu_type = Some(cpu_type_name(arch.cpu_type));
        found.cpu_subtype = Some(arch.cpu_subtype);
    }
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v0>::zeroed();
    // SAFETY: the buffer is the structure the flavor asked for fills.
    let status = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V0,
            usage.as_mut_ptr().cast(),
        )
    };
    if status == 0 {
        // SAFETY: the call succeeded, so the structure is filled in.
        found.wired_memory = Some(unsafe { usage.assume_init() }.ri_wired_size);
    }
    found
}

/// A process as the kernel's own table has it: what is known of one that
/// has ended and not yet been waited for, and of the kernel itself, which
/// the process library leaves out.
#[cfg(target_os = "macos")]
struct Listed {
    pid: u32,
    parent_pid: u32,
    name: String,
    /// The kernel's number for its state: 5 is one that has ended.
    status: u8,
    nice: i8,
    started_ms: Option<i64>,
    user_id: u32,
    saved_user_id: u32,
    group_id: u32,
    saved_group_id: u32,
    effective_user_id: u32,
    effective_group_id: u32,
    process_group: u32,
    translated: bool,
}

/// Every process in the kernel's table. The table's records are read by
/// where each value is, which has not moved since 64-bit macOS began;
/// if a record is not the size it has had since then, nothing is read.
#[cfg(target_os = "macos")]
fn kernel_table() -> Vec<Listed> {
    const RECORD: usize = 648;
    let mut name = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
    let mut table = Vec::new();
    // Asked for twice over: the table may grow between being measured
    // and being read.
    for _ in 0..4 {
        let mut size = 0usize;
        // SAFETY: with no buffer the call only says how much it has.
        let measured = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                4,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if measured != 0 {
            return Vec::new();
        }
        size += size / 8 + RECORD;
        table = vec![0u8; size];
        // SAFETY: the buffer is `size` bytes, and the kernel writes no
        // more than that and says how much it wrote.
        let read = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                4,
                table.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if read == 0 {
            table.truncate(size);
            break;
        }
        table.clear();
    }
    if table.len() % RECORD != 0 {
        return Vec::new();
    }
    let u32_at = |record: &[u8], at: usize| {
        u32::from_ne_bytes(record[at..at + 4].try_into().expect("four bytes"))
    };
    table
        .chunks_exact(RECORD)
        .map(|record| {
            let seconds = i64::from_ne_bytes(record[..8].try_into().expect("eight bytes"));
            let micros = i64::from(u32_at(record, 8));
            let text = &record[243..260];
            let end = text
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(text.len());
            Listed {
                pid: u32_at(record, 40),
                parent_pid: u32_at(record, 560),
                name: String::from_utf8_lossy(&text[..end]).into_owned(),
                status: record[36],
                nice: record[242] as i8,
                started_ms: (seconds > 0).then(|| seconds * 1000 + micros / 1000),
                user_id: u32_at(record, 392),
                saved_user_id: u32_at(record, 396),
                group_id: u32_at(record, 400),
                saved_group_id: u32_at(record, 404),
                effective_user_id: u32_at(record, 420),
                effective_group_id: u32_at(record, 428),
                process_group: u32_at(record, 564),
                translated: u32_at(record, 32) & 0x0002_0000 != 0,
            }
        })
        .collect()
}

/// The processes the library left out, from the kernel's table: those
/// that have ended and wait to be collected by their parent, and the
/// kernel itself.
#[cfg(target_os = "macos")]
fn left_out(entries: &mut Vec<Entry>) {
    let table = kernel_table();
    let known: std::collections::HashMap<u32, String> = entries
        .iter()
        .map(|entry| (entry.pid, entry.name.clone()))
        .chain(table.iter().map(|listed| (listed.pid, listed.name.clone())))
        .collect();
    let parents: std::collections::HashMap<u32, u32> = table
        .iter()
        .map(|listed| (listed.pid, listed.parent_pid))
        .collect();
    let started: std::collections::HashMap<u32, i64> = table
        .iter()
        .filter_map(|listed| Some((listed.pid, listed.started_ms?)))
        .collect();
    // The library gives no parent for the first process, whose parent is
    // the kernel, and a start to the second where the kernel has it to
    // the millisecond.
    for entry in entries.iter_mut() {
        if let Some(started) = started.get(&entry.pid) {
            if entry
                .created
                .is_none_or(|created| created / 1000 == started / 1000)
            {
                entry.created = Some(*started);
            }
        }
        if entry.parent_pid.is_none() {
            entry.parent_pid = parents.get(&entry.pid).copied();
            entry.parent = entry
                .parent_pid
                .filter(|parent| *parent != entry.pid)
                .and_then(|parent| known.get(&parent).cloned());
        }
    }
    let have: std::collections::HashSet<u32> = entries.iter().map(|entry| entry.pid).collect();
    for listed in table {
        if have.contains(&listed.pid) {
            continue;
        }
        let mut more = native(listed.pid);
        if let Some(folders) =
            pid_info::<libc::proc_vnodepathinfo>(listed.pid, libc::PROC_PIDVNODEPATHINFO)
        {
            let text = |path: &[[libc::c_char; 32]; 32]| {
                let bytes: Vec<u8> = path
                    .iter()
                    .flatten()
                    .map(|byte| *byte as u8)
                    .take_while(|byte| *byte != 0)
                    .collect();
                (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
            };
            more.working_directory = text(&folders.pvi_cdir.vip_path);
            more.root_directory = text(&folders.pvi_rdir.vip_path);
        }
        let on_disk = more
            .path
            .as_deref()
            .map(|path| std::path::Path::new(path).exists());
        entries.push(Entry {
            pid: listed.pid,
            name: listed.name,
            path: more.path,
            on_disk,
            parent_pid: Some(listed.parent_pid),
            parent: (listed.parent_pid != listed.pid)
                .then(|| known.get(&listed.parent_pid).cloned())
                .flatten(),
            user: crate::processes::name_of_user(listed.user_id),
            user_id: Some(listed.user_id.to_string()),
            group_id: Some(listed.group_id.to_string()),
            effective_user_id: Some(listed.effective_user_id.to_string()),
            effective_group_id: Some(listed.effective_group_id.to_string()),
            working_directory: more.working_directory,
            root_directory: more.root_directory,
            saved_user_id: Some(listed.saved_user_id.to_string()),
            saved_group_id: Some(listed.saved_group_id.to_string()),
            process_group: Some(listed.process_group),
            nice: Some(i32::from(listed.nice)),
            created: listed.started_ms,
            state: Some(
                match listed.status {
                    1 => "idle",
                    3 => "sleep",
                    4 => "stop",
                    5 => "zombie",
                    _ => "runnable",
                }
                .to_string(),
            ),
            threads: more.threads,
            handles: more.handles,
            user_time_ms: more.user_time_ms,
            kernel_time_ms: more.kernel_time_ms,
            translated: more.translated.or(Some(listed.translated)),
            cpu_type: more.cpu_type,
            cpu_subtype: more.cpu_subtype,
            wired_memory: more.wired_memory,
            unique_id: more.unique_id,
            parent_unique_id: more.parent_unique_id,
            executable_uuid: more.executable_uuid,
            ..Entry::default()
        });
    }
}

#[cfg(not(windows))]
fn gather_portable() -> Result<Vec<Entry>, LiveError> {
    use crate::processes::{command_line, Snapshot};

    let snapshot = Snapshot::take();
    let host_mounts = crate::processes::mount_namespace(1);
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut entries: Vec<Entry> = snapshot
        .system
        .processes()
        .values()
        .filter(|p| crate::processes::is_process(p))
        .map(|p| {
            let disk = p.disk_usage();
            let native = native(p.pid().as_u32());
            // The file the kernel is running, where it says: the library
            // gives the path the process was started by, which may be a
            // link to it.
            let path = native
                .path
                .or_else(|| p.exe().map(|e| e.display().to_string()));
            let file = crate::processes::running_file(p.pid().as_u32());
            let on_disk = match &file {
                Some(file) => Some(file.on_disk),
                None => path
                    .as_deref()
                    .map(|path| std::path::Path::new(path).exists()),
            };
            let mounts = crate::processes::mount_namespace(p.pid().as_u32());
            let folder = |path: Option<&std::path::Path>| {
                path.map(|path| path.display().to_string())
                    .filter(|path| !path.is_empty())
            };
            Entry {
                pid: p.pid().as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                path,
                image: file.and_then(|file| file.image),
                on_disk,
                mount_namespace: mounts,
                host_mount_namespace: mounts.zip(host_mounts).map(|(own, host)| own == host),
                command_line: command_line(p.cmd()),
                // The kernel starts the first process and its own threads:
                // their parent is 0, which the library leaves out.
                parent_pid: p
                    .parent()
                    .map(|pid| pid.as_u32())
                    .or(cfg!(target_os = "linux").then_some(0)),
                parent: p
                    .parent()
                    .and_then(|pid| snapshot.system.process(pid))
                    .map(|parent| parent.name().to_string_lossy().into_owned()),
                user: p.user_id().and_then(|id| snapshot.user_name(id)),
                user_id: p.user_id().map(|id| id.to_string()),
                group_id: p.group_id().map(|id| id.to_string()),
                effective_user_id: p.effective_user_id().map(|id| id.to_string()),
                effective_group_id: p.effective_group_id().map(|id| id.to_string()),
                saved_user_id: native.saved_user_id,
                saved_group_id: native.saved_group_id,
                process_group: native.process_group,
                nice: native.nice,
                translated: native.translated,
                cpu_type: native.cpu_type,
                cpu_subtype: native.cpu_subtype,
                wired_memory: native.wired_memory,
                unique_id: native.unique_id,
                parent_unique_id: native.parent_unique_id,
                executable_uuid: native.executable_uuid,
                working_directory: folder(p.cwd()),
                root_directory: folder(p.root()),
                virtual_memory: Some(p.virtual_memory()),
                user_time_ms: native.user_time_ms,
                kernel_time_ms: native.kernel_time_ms,
                session_id: p.session_id().map(|pid| pid.as_u32()),
                created: (p.start_time() > 0).then(|| p.start_time() as i64 * 1000),
                terminated: None,
                state: Some(p.status().to_string().to_lowercase()),
                memory: Some(p.memory()),
                threads: p
                    .tasks()
                    .map(|tasks| tasks.len() as u32 + 1)
                    .or(native.threads),
                handles: native.handles,
                cpu_time_ms: Some(p.accumulated_cpu_time()),
                bytes_read: Some(disk.total_read_bytes),
                bytes_write: Some(disk.total_written_bytes),
                ..Entry::default()
            }
        })
        .collect();
    #[cfg(target_os = "macos")]
    left_out(&mut entries);
    Ok(entries)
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

    /// Set for the copy of the tests that is started only to be looked at.
    #[cfg(target_os = "linux")]
    const WAIT: &str = "FORENSICKLE_TEST_WAITS";

    /// Not a check: what the copy started by the test below does, which is
    /// wait until that test stops it. Run any other way, it does nothing.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run only as the process another test starts"]
    fn waits_to_be_stopped() {
        if std::env::var_os(WAIT).is_some() {
            std::thread::sleep(std::time::Duration::from_secs(120));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hashes_the_file_that_runs_and_not_the_one_now_at_its_path() {
        let folder = std::env::temp_dir().join(format!("fs-replaced-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        // The program that waits is a copy of this one, told to do nothing
        // but wait (`waits_to_be_stopped`, below). A copy of the system's
        // `sleep` is not relied on: on a system whose commands are one
        // program that goes by many names, a copy under another name
        // stops at once.
        let copy = folder.join("worker");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let sum = forensickle_core::hash::hash_file_all(&copy).unwrap().sha256;
        let mut child = std::process::Command::new(&copy)
            .args([
                "--exact",
                "process_list::tests::waits_to_be_stopped",
                "--ignored",
            ])
            .env(WAIT, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let find = || {
            let entries = ProcessList.collect().unwrap();
            entries
                .into_iter()
                .find(|e| e["pid"] == child.id())
                .unwrap()
        };
        let before = find();
        std::fs::remove_file(&copy).unwrap();
        let deleted = find();
        std::fs::write(&copy, "another file").unwrap();
        let replaced = find();
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();

        assert_eq!(before["on_disk"], true);
        for entry in [&before, &deleted, &replaced] {
            assert_eq!(entry["path"], copy.display().to_string());
            assert_eq!(entry["sha256"], sum);
        }
        assert_eq!(deleted["on_disk"], false);
        assert_eq!(replaced["on_disk"], false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_says_which_set_of_mounts_a_process_sees() {
        let entries = ProcessList.collect().unwrap();
        let me = entries
            .iter()
            .find(|e| e["pid"] == std::process::id())
            .unwrap();
        let link = std::fs::read_link("/proc/self/ns/mnt").unwrap();
        assert_eq!(
            format!("mnt:[{}]", me["mount_namespace"].as_u64().unwrap()),
            link.display().to_string()
        );
        // Whether it is the machine's is known only where the first
        // process can be asked, which takes root.
        if let Ok(first) = std::fs::read_link("/proc/1/ns/mnt") {
            assert_eq!(me["host_mount_namespace"], first == link);
        } else {
            assert_eq!(me["host_mount_namespace"], Value::Null);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_lists_the_kernels_own_threads() {
        // A container does not see them.
        if std::fs::read_to_string("/proc/2/comm").is_ok_and(|name| name == "kthreadd\n") {
            let entries = ProcessList.collect().unwrap();
            let kernel = entries.iter().find(|e| e["pid"] == 2).unwrap();
            assert_eq!(kernel["name"], "kthreadd");
            assert_eq!(kernel["parent_pid"], 0);
            assert_eq!(kernel["path"], Value::Null);
            assert!(entries.iter().any(|e| e["parent_pid"] == 2));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_says_where_this_process_is_and_what_it_was_built_for() {
        let entries = ProcessList.collect().unwrap();
        let me = entries
            .iter()
            .find(|e| e["pid"] == std::process::id())
            .unwrap();
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(me["working_directory"], here.display().to_string());
        assert_eq!(me["on_disk"], true);
        assert_eq!(me["translated"], false);
        let built_for = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        assert_eq!(me["cpu_type"], built_for);
        assert_eq!(me["group_id"], me["effective_group_id"]);
        assert_eq!(me["user_id"], me["saved_user_id"]);
        assert!(me["process_group"].as_u64().unwrap() > 0);
        // A test has at least what it reads from, writes to and complains to.
        assert!(me["handles"].as_u64().unwrap() >= 3);
        // Whatever priority the tests were started with, which is not
        // always the ordinary one.
        // SAFETY: the call only reads this process's own priority.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        assert_eq!(me["nice"], nice);
        assert!(me["user"].is_string());
        assert!(me["user_time_ms"].is_u64() && me["kernel_time_ms"].is_u64());
        assert!(me["virtual_memory"].as_u64().unwrap() > me["memory"].as_u64().unwrap());
        // The kernel's path has no link left in it.
        let path = std::path::Path::new(me["path"].as_str().unwrap());
        assert_eq!(path.canonicalize().unwrap(), path);
        assert!(me["unique_id"].as_u64().unwrap() > 0);
        assert!(me["parent_unique_id"].as_u64().unwrap() > 0);
        assert_eq!(me["executable_uuid"].as_str().unwrap().len(), 36);
        assert_eq!(cpu_type_name(0x0100_0007), "x86_64");

        // The kernel's table is read by where its values are: what it
        // says of this process is what the system calls say.
        let table = kernel_table();
        let listed = table.iter().find(|l| l.pid == std::process::id()).unwrap();
        assert_eq!(listed.parent_pid, std::os::unix::process::parent_id());
        // SAFETY: these calls only read the caller's own ids.
        let (user, group, family) = unsafe { (libc::getuid(), libc::getgid(), libc::getpgrp()) };
        assert_eq!((listed.user_id, listed.group_id), (user, group));
        assert_eq!(listed.effective_user_id, user);
        assert_eq!(listed.process_group, family as u32);
        assert_eq!(listed.started_ms, me["created"].as_i64());
        assert_eq!(listed.effective_group_id, group);
        assert!(!listed.translated);
        assert!(me["name"].as_str().unwrap().starts_with(&listed.name));
        // The kernel and the first process are both listed, the one the
        // parent of the other.
        assert_eq!(entries[0]["pid"], 0);
        assert_eq!(entries[0]["name"], "kernel_task");
        assert_eq!(entries[1]["parent_pid"], 0);
        assert_eq!(entries[1]["parent"], "kernel_task");
        assert_eq!(entries[0]["parent"], Value::Null);
        assert_eq!(cpu_type_name(99), "99");
    }

    /// Writes what is collected now to the file `FS_DUMP` names: for
    /// setting it beside another tool's reading by hand.
    #[test]
    #[ignore]
    fn dump() {
        if let Ok(path) = std::env::var("FS_DUMP") {
            let entries = ProcessList.collect().unwrap();
            std::fs::write(path, serde_json::to_vec(&entries).unwrap()).unwrap();
        }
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
