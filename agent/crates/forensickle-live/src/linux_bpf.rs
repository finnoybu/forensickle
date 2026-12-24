//! `bpf_programs`: the eBPF programs loaded in the running kernel, the
//! maps they keep their data in, and the links that attach them, as
//! `bpftool prog`, `map` and `link show` list them, with the files that
//! pin them in the BPF file system and the processes that hold them.
//! eBPF is how tracing tools, security agents, systemd and container
//! networking reach into the kernel, and how eBPF rootkits and implants
//! (ebpfkit, TripleCross, boopkit and their kind) hide files,
//! processes and traffic, steal what is typed, or wait for a magic packet.
//! This is what UAC's `bpftool` and `ebpf` artifacts gather, read here
//! from the kernel by the `bpf` system call, so `bpftool` is not needed.
//!
//! One entry for each object, by `record` (`program`, `map`, `link`):
//!   id, type, name      the kernel's id, the type, and the name given
//!                       (the kernel keeps its first 15 characters)
//!   tag                 a program's hash of its instructions
//!   loaded              when a program was loaded, UTC epoch ms
//!   uid, username       who loaded a program
//!   gpl                 whether a program declared a GPL licence
//!   map_ids             the maps a program uses
//!   xlated_size, jited_size, verified_insns
//!                       a program's size as verified and as compiled
//!   run_count, run_time_ns   where `kernel.bpf_stats_enabled` is on
//!   btf_id              the type information loaded with it
//!   key_size, value_size, max_entries, flags   a map's shape
//!   program_id          the program a link attaches
//!   attach_type, target where a link attaches: a cgroup's path, an
//!                       interface, a tracepoint, a network namespace,
//!                       or the kernel type it hooks
//!   pinned              the files in the BPF file system that pin it
//!   holders             the processes holding it open, `name(pid)`
//!
//! Needs root. Classic BPF socket filters (`tcpdump`'s, BPFDoor's) are
//! not eBPF objects the kernel lists; `raw_sockets` shows their sockets.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "record",
    "id",
    "type",
    "name",
    "tag",
    "loaded",
    "uid",
    "username",
    "gpl",
    "map_ids",
    "xlated_size",
    "jited_size",
    "verified_insns",
    "run_count",
    "run_time_ns",
    "btf_id",
    "key_size",
    "value_size",
    "max_entries",
    "flags",
    "program_id",
    "attach_type",
    "target",
    "pinned",
    "holders",
];

const PROGRAM_TYPES: &[&str] = &[
    "unspec",
    "socket_filter",
    "kprobe",
    "sched_cls",
    "sched_act",
    "tracepoint",
    "xdp",
    "perf_event",
    "cgroup_skb",
    "cgroup_sock",
    "lwt_in",
    "lwt_out",
    "lwt_xmit",
    "sock_ops",
    "sk_skb",
    "cgroup_device",
    "sk_msg",
    "raw_tracepoint",
    "cgroup_sock_addr",
    "lwt_seg6local",
    "lirc_mode2",
    "sk_reuseport",
    "flow_dissector",
    "cgroup_sysctl",
    "raw_tracepoint_writable",
    "cgroup_sockopt",
    "tracing",
    "struct_ops",
    "ext",
    "lsm",
    "sk_lookup",
    "syscall",
    "netfilter",
];

const MAP_TYPES: &[&str] = &[
    "unspec",
    "hash",
    "array",
    "prog_array",
    "perf_event_array",
    "percpu_hash",
    "percpu_array",
    "stack_trace",
    "cgroup_array",
    "lru_hash",
    "lru_percpu_hash",
    "lpm_trie",
    "array_of_maps",
    "hash_of_maps",
    "devmap",
    "sockmap",
    "cpumap",
    "xskmap",
    "sockhash",
    "cgroup_storage",
    "reuseport_sockarray",
    "percpu_cgroup_storage",
    "queue",
    "stack",
    "sk_storage",
    "devmap_hash",
    "struct_ops",
    "ringbuf",
    "inode_storage",
    "task_storage",
    "bloom_filter",
    "user_ringbuf",
    "cgrp_storage",
    "arena",
];

const LINK_TYPES: &[&str] = &[
    "unspec",
    "raw_tracepoint",
    "tracing",
    "cgroup",
    "iter",
    "netns",
    "xdp",
    "perf_event",
    "kprobe_multi",
    "struct_ops",
    "netfilter",
    "tcx",
    "uprobe_multi",
    "netkit",
    "sockmap",
];

const ATTACH_TYPES: &[&str] = &[
    "cgroup_inet_ingress",
    "cgroup_inet_egress",
    "cgroup_inet_sock_create",
    "cgroup_sock_ops",
    "sk_skb_stream_parser",
    "sk_skb_stream_verdict",
    "cgroup_device",
    "sk_msg_verdict",
    "cgroup_inet4_bind",
    "cgroup_inet6_bind",
    "cgroup_inet4_connect",
    "cgroup_inet6_connect",
    "cgroup_inet4_post_bind",
    "cgroup_inet6_post_bind",
    "cgroup_udp4_sendmsg",
    "cgroup_udp6_sendmsg",
    "lirc_mode2",
    "flow_dissector",
    "cgroup_sysctl",
    "cgroup_udp4_recvmsg",
    "cgroup_udp6_recvmsg",
    "cgroup_getsockopt",
    "cgroup_setsockopt",
    "trace_raw_tp",
    "trace_fentry",
    "trace_fexit",
    "modify_return",
    "lsm_mac",
    "trace_iter",
    "cgroup_inet4_getpeername",
    "cgroup_inet6_getpeername",
    "cgroup_inet4_getsockname",
    "cgroup_inet6_getsockname",
    "xdp_devmap",
    "cgroup_inet_sock_release",
    "xdp_cpumap",
    "sk_lookup",
    "xdp",
    "sk_skb_verdict",
    "sk_reuseport_select",
    "sk_reuseport_select_or_migrate",
    "perf_event",
    "trace_kprobe_multi",
    "lsm_cgroup",
    "struct_ops",
    "netfilter",
    "tcx_ingress",
    "tcx_egress",
    "trace_uprobe_multi",
    "cgroup_unix_connect",
    "cgroup_unix_sendmsg",
    "cgroup_unix_recvmsg",
    "cgroup_unix_getpeername",
    "cgroup_unix_getsockname",
    "netkit_primary",
    "netkit_peer",
    "trace_kprobe_session",
    "trace_uprobe_session",
];

fn named(names: &[&str], number: u32) -> String {
    names
        .get(number as usize)
        .map(|name| name.to_string())
        .unwrap_or_else(|| number.to_string())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

fn name_at(bytes: &[u8], at: usize) -> Option<String> {
    let raw = bytes.get(at..at + 16)?;
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    (end > 0).then(|| String::from_utf8_lossy(&raw[..end]).into_owned())
}

fn blank(record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

fn some(number: u64) -> Value {
    if number == 0 {
        Value::Null
    } else {
        json!(number)
    }
}

/// A program from its `bpf_prog_info`. `boot_ms` is when the machine
/// started, UTC epoch ms, the load time being counted from it.
fn program(info: &[u8], map_ids: &[u32], boot_ms: Option<f64>) -> Map<String, Value> {
    let mut entry = blank("program");
    entry.insert("type".into(), json!(named(PROGRAM_TYPES, u32_at(info, 0))));
    entry.insert("id".into(), json!(u32_at(info, 4)));
    let tag: String = info[8..16].iter().map(|b| format!("{b:02x}")).collect();
    entry.insert("tag".into(), json!(tag));
    entry.insert("jited_size".into(), json!(u32_at(info, 16)));
    entry.insert("xlated_size".into(), json!(u32_at(info, 20)));
    let load = u64_at(info, 40);
    entry.insert(
        "loaded".into(),
        json!(boot_ms
            .filter(|_| load != 0)
            .map(|boot| (boot + load as f64 / 1e6) as i64)),
    );
    let uid = u32_at(info, 48);
    entry.insert("uid".into(), json!(uid));
    #[cfg(not(windows))]
    entry.insert(
        "username".into(),
        json!(crate::processes::name_of_user(uid)),
    );
    entry.insert("map_ids".into(), json!(map_ids));
    entry.insert("name".into(), json!(name_at(info, 64)));
    entry.insert("gpl".into(), json!(u32_at(info, 84) & 1 == 1));
    entry.insert("btf_id".into(), some(u32_at(info, 128).into()));
    entry.insert("run_time_ns".into(), some(u64_at(info, 192)));
    entry.insert("run_count".into(), some(u64_at(info, 200)));
    entry.insert("verified_insns".into(), some(u32_at(info, 216).into()));
    entry
}

/// A map from its `bpf_map_info`.
fn map(info: &[u8]) -> Map<String, Value> {
    let mut entry = blank("map");
    entry.insert("type".into(), json!(named(MAP_TYPES, u32_at(info, 0))));
    entry.insert("id".into(), json!(u32_at(info, 4)));
    entry.insert("key_size".into(), json!(u32_at(info, 8)));
    entry.insert("value_size".into(), json!(u32_at(info, 12)));
    entry.insert("max_entries".into(), json!(u32_at(info, 16)));
    entry.insert("flags".into(), json!(u32_at(info, 20)));
    entry.insert("name".into(), json!(name_at(info, 24)));
    entry.insert("btf_id".into(), some(u32_at(info, 64).into()));
    entry
}

/// A link from its `bpf_link_info`. `tracepoint` is the name the kernel
/// gave for a raw tracepoint link, `cgroups` each cgroup's path by its
/// id, `interface` an interface's name by its index.
fn link(
    info: &[u8],
    tracepoint: Option<String>,
    cgroups: &HashMap<u64, String>,
    interface: &dyn Fn(u32) -> Option<String>,
) -> Map<String, Value> {
    let mut entry = blank("link");
    let kind = u32_at(info, 0);
    entry.insert("type".into(), json!(named(LINK_TYPES, kind)));
    entry.insert("id".into(), json!(u32_at(info, 4)));
    entry.insert("program_id".into(), json!(u32_at(info, 8)));
    let attach = |at: usize| json!(named(ATTACH_TYPES, u32_at(info, at)));
    let device = |index: u32| interface(index).unwrap_or_else(|| format!("ifindex {index}"));
    match kind {
        1 => {
            entry.insert("target".into(), json!(tracepoint));
        }
        2 => {
            entry.insert("attach_type".into(), attach(16));
            entry.insert(
                "target".into(),
                json!(format!(
                    "BTF object {} type {}",
                    u32_at(info, 20),
                    u32_at(info, 24)
                )),
            );
        }
        3 => {
            let id = u64_at(info, 16);
            entry.insert("attach_type".into(), attach(24));
            entry.insert(
                "target".into(),
                json!(cgroups
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| format!("cgroup {id}"))),
            );
        }
        5 => {
            entry.insert("attach_type".into(), attach(20));
            entry.insert(
                "target".into(),
                json!(format!("net namespace {}", u32_at(info, 16))),
            );
        }
        6 => {
            entry.insert("target".into(), json!(device(u32_at(info, 16))));
        }
        11 | 13 => {
            entry.insert("attach_type".into(), attach(20));
            entry.insert("target".into(), json!(device(u32_at(info, 16))));
        }
        _ => {}
    }
    entry
}

/// The kind and id of a BPF object from its `fdinfo`.
fn object_of(fdinfo: &str) -> Option<(&'static str, u32)> {
    let field = |key: &str| {
        fdinfo.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|rest| rest.trim().parse::<u32>().ok())
        })
    };
    if let Some(id) = field("link_id:") {
        return Some(("link", id));
    }
    if let Some(id) = field("map_id:") {
        return Some(("map", id));
    }
    field("prog_id:").map(|id| ("program", id))
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::ffi::CString;

    const GET_NEXT: [u32; 3] = [11, 12, 31]; // program, map, link
    const BY_ID: [u32; 3] = [13, 14, 30];
    const OBJ_GET: u32 = 7;
    const INFO_BY_FD: u32 = 15;

    unsafe fn bpf(command: u32, attr: &mut [u8; 128]) -> i64 {
        libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), attr.len()) as i64
    }

    /// Every id of one kind of object.
    pub fn ids(kind: usize) -> Result<Vec<u32>, String> {
        let mut out = Vec::new();
        let mut start = 0u32;
        loop {
            let mut attr = [0u8; 128];
            attr[0..4].copy_from_slice(&start.to_ne_bytes());
            // SAFETY: the attribute buffer is ours, and its size is given.
            if unsafe { bpf(GET_NEXT[kind], &mut attr) } < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(out);
                }
                return Err(format!("the kernel refused to list BPF objects: {error}"));
            }
            start = u32_at(&attr, 4);
            out.push(start);
            if out.len() > 1_000_000 {
                return Ok(out);
            }
        }
    }

    pub struct Fd(pub i32);

    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: the descriptor is ours and closed once.
            unsafe { libc::close(self.0) };
        }
    }

    pub fn open(kind: usize, id: u32) -> Option<Fd> {
        let mut attr = [0u8; 128];
        attr[0..4].copy_from_slice(&id.to_ne_bytes());
        // SAFETY: as above.
        let fd = unsafe { bpf(BY_ID[kind], &mut attr) };
        (fd >= 0).then_some(Fd(fd as i32))
    }

    /// The information the kernel gives for an open object, into `info`.
    pub fn info(fd: &Fd, info: &mut [u8]) -> bool {
        let mut attr = [0u8; 128];
        attr[0..4].copy_from_slice(&(fd.0 as u32).to_ne_bytes());
        attr[4..8].copy_from_slice(&(info.len() as u32).to_ne_bytes());
        attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
        // SAFETY: `info` outlives the call, and its length is given.
        unsafe { bpf(INFO_BY_FD, &mut attr) >= 0 }
    }

    /// A program's information, with its maps' ids.
    pub fn program_info(fd: &Fd) -> Option<(Vec<u8>, Vec<u32>)> {
        let mut ids = vec![0u32; 1024];
        let mut info = vec![0u8; 256];
        info[52..56].copy_from_slice(&(ids.len() as u32).to_ne_bytes());
        info[56..64].copy_from_slice(&(ids.as_mut_ptr() as u64).to_ne_bytes());
        if !self::info(fd, &mut info) {
            return None;
        }
        let count = (u32_at(&info, 52) as usize).min(ids.len());
        ids.truncate(count);
        Some((info, ids))
    }

    /// A link's information, with a raw tracepoint's name.
    pub fn link_info(fd: &Fd) -> Option<(Vec<u8>, Option<String>)> {
        let mut info = vec![0u8; 128];
        if !self::info(fd, &mut info) {
            return None;
        }
        if u32_at(&info, 0) != 1 {
            return Some((info, None));
        }
        let mut name = vec![0u8; 256];
        let mut again = vec![0u8; 128];
        again[16..24].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        again[24..28].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        let tracepoint = self::info(fd, &mut again).then(|| {
            let end = name.iter().position(|b| *b == 0).unwrap_or(0);
            String::from_utf8_lossy(&name[..end]).into_owned()
        });
        Some((info, tracepoint.filter(|t| !t.is_empty())))
    }

    /// The object a file in the BPF file system pins.
    pub fn pinned(path: &str) -> Option<(&'static str, u32)> {
        let name = CString::new(path).ok()?;
        let mut attr = [0u8; 128];
        attr[0..8].copy_from_slice(&(name.as_ptr() as u64).to_ne_bytes());
        attr[12..16].copy_from_slice(&(libc::O_RDONLY as u32).to_ne_bytes());
        // SAFETY: `name` outlives the call.
        let fd = unsafe { bpf(OBJ_GET, &mut attr) };
        if fd < 0 {
            return None;
        }
        let fd = Fd(fd as i32);
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.0)).ok()?;
        object_of(&text)
    }

    pub fn interface(index: u32) -> Option<String> {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: the buffer is IF_NAMESIZE long, as the call needs.
        let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
        if found.is_null() {
            return None;
        }
        // SAFETY: if_indextoname wrote a terminated name.
        Some(
            unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    /// When the machine started, UTC epoch ms, from the two clocks.
    pub fn boot_ms() -> Option<f64> {
        let now = |clock| {
            let mut time = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `time` is ours.
            (unsafe { libc::clock_gettime(clock, &mut time) } == 0)
                .then(|| time.tv_sec as f64 * 1e3 + time.tv_nsec as f64 / 1e6)
        };
        Some(now(libc::CLOCK_REALTIME)? - now(libc::CLOCK_BOOTTIME)?)
    }
}

/// Each file in the BPF file systems mounted, by the object it pins.
#[cfg(target_os = "linux")]
fn pins() -> HashMap<(&'static str, u32), Vec<String>> {
    let mut out: HashMap<(&'static str, u32), Vec<String>> = HashMap::new();
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let mut todo: Vec<std::path::PathBuf> = mounts
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            (words.get(2) == Some(&"bpf")).then(|| words[1].replace("\\040", " ").into())
        })
        .collect();
    let mut seen = 0;
    while let Some(dir) = todo.pop() {
        let Ok(items) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in items.flatten() {
            seen += 1;
            if seen > 100_000 {
                return out;
            }
            let path = item.path();
            match item.file_type() {
                Ok(kind) if kind.is_dir() => todo.push(path),
                Ok(kind) if kind.is_file() => {
                    let text = path.to_string_lossy().into_owned();
                    if let Some(object) = native::pinned(&text) {
                        out.entry(object).or_default().push(text);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Each process holding a BPF object open, by the object.
#[cfg(target_os = "linux")]
fn holders() -> HashMap<(&'static str, u32), Vec<String>> {
    let mut out: HashMap<(&'static str, u32), Vec<String>> = HashMap::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return out;
    };
    for process in processes.flatten() {
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let mut name = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            if !target.to_string_lossy().starts_with("anon_inode:bpf") {
                continue;
            }
            let info = format!("/proc/{pid}/fdinfo/{}", fd.file_name().to_string_lossy());
            let Some(object) = std::fs::read_to_string(info)
                .ok()
                .and_then(|t| object_of(&t))
            else {
                continue;
            };
            let name = name.get_or_insert_with(|| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|c| c.trim_end().to_string())
                    .unwrap_or_default()
            });
            let holder = format!("{name}({pid})");
            let list = out.entry(object).or_default();
            if !list.contains(&holder) {
                list.push(holder);
            }
        }
    }
    out
}

/// Each cgroup's path under `/sys/fs/cgroup`, by its id (its inode).
#[cfg(target_os = "linux")]
fn cgroups() -> HashMap<u64, String> {
    use std::os::unix::fs::MetadataExt;
    let mut out = HashMap::new();
    let root = std::path::Path::new("/sys/fs/cgroup");
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        if let Ok(meta) = std::fs::metadata(&dir) {
            let path = dir.strip_prefix(root).unwrap_or(&dir).to_string_lossy();
            out.insert(meta.ino(), format!("/{path}"));
        }
        if out.len() > 200_000 {
            break;
        }
        if let Ok(items) = std::fs::read_dir(&dir) {
            for item in items.flatten() {
                if item.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    todo.push(item.path());
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn collect_all() -> Result<Vec<Value>, String> {
    let program_ids = native::ids(0)?;
    let pins = pins();
    let holders = holders();
    let cgroups = cgroups();
    let boot = native::boot_ms();
    let mut out = Vec::new();
    let finish = |mut entry: Map<String, Value>, kind: &'static str, id: u32| {
        entry.insert("pinned".into(), json!(pins.get(&(kind, id))));
        entry.insert("holders".into(), json!(holders.get(&(kind, id))));
        Value::Object(entry)
    };
    for id in program_ids {
        let Some(fd) = native::open(0, id) else {
            continue;
        };
        if let Some((info, maps)) = native::program_info(&fd) {
            out.push(finish(program(&info, &maps, boot), "program", id));
        }
    }
    for id in native::ids(1)? {
        let Some(fd) = native::open(1, id) else {
            continue;
        };
        let mut info = vec![0u8; 128];
        if native::info(&fd, &mut info) {
            out.push(finish(map(&info), "map", id));
        }
    }
    // Links came in kernel 5.8; an older kernel does not list them.
    for id in native::ids(2).unwrap_or_default() {
        let Some(fd) = native::open(2, id) else {
            continue;
        };
        if let Some((info, tracepoint)) = native::link_info(&fd) {
            let entry = link(&info, tracepoint, &cgroups, &native::interface);
            out.push(finish(entry, "link", id));
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn collect_all() -> Result<Vec<Value>, String> {
    Err("eBPF here is Linux's".into())
}

pub struct BpfPrograms;

impl LiveCollector for BpfPrograms {
    fn artifact_id(&self) -> &'static str {
        "bpf_programs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        collect_all().map_err(LiveError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(info: &mut [u8], at: usize, value: u32) {
        info[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put64(info: &mut [u8], at: usize, value: u64) {
        info[at..at + 8].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn programs_maps_and_links() {
        let mut info = vec![0u8; 256];
        put32(&mut info, 0, 29);
        put32(&mut info, 4, 42);
        info[8..16].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3]);
        put32(&mut info, 16, 448);
        put32(&mut info, 20, 784);
        put64(&mut info, 40, 5_000_000_000);
        info[64..64 + 15].copy_from_slice(b"restrict_filesy");
        put32(&mut info, 84, 1);
        put32(&mut info, 216, 31);
        let entry = program(&info, &[3, 4], Some(1_000_000.0));
        assert_eq!(entry["type"], "lsm");
        assert_eq!(entry["id"], 42);
        assert_eq!(entry["tag"], "deadbeef00010203");
        assert_eq!(entry["loaded"], 1_005_000);
        assert_eq!(entry["name"], "restrict_filesy");
        assert_eq!(entry["gpl"], true);
        assert_eq!(entry["map_ids"], json!([3, 4]));
        assert_eq!(entry["xlated_size"], 784);
        assert_eq!(entry["verified_insns"], 31);
        assert_eq!(entry["run_count"], Value::Null);
        assert_eq!(entry.len(), FIELDS.len());

        let mut info = vec![0u8; 128];
        put32(&mut info, 0, 27);
        put32(&mut info, 4, 3);
        put32(&mut info, 16, 4096);
        info[24..29].copy_from_slice(b"rbuf\0");
        let entry = map(&info);
        assert_eq!(entry["type"], "ringbuf");
        assert_eq!(entry["max_entries"], 4096);
        assert_eq!(entry["name"], "rbuf");

        let cgroups: HashMap<u64, String> =
            [(77u64, "/system.slice/lab.service".to_string())].into();
        let names = |index: u32| (index == 2).then(|| "eth0".to_string());
        let mut info = vec![0u8; 128];
        put32(&mut info, 0, 3);
        put32(&mut info, 4, 9);
        put32(&mut info, 8, 42);
        put64(&mut info, 16, 77);
        put32(&mut info, 24, 1);
        let entry = link(&info, None, &cgroups, &names);
        assert_eq!(entry["type"], "cgroup");
        assert_eq!(entry["program_id"], 42);
        assert_eq!(entry["attach_type"], "cgroup_inet_egress");
        assert_eq!(entry["target"], "/system.slice/lab.service");
        let mut info = vec![0u8; 128];
        put32(&mut info, 0, 6);
        put32(&mut info, 16, 2);
        assert_eq!(link(&info, None, &cgroups, &names)["target"], "eth0");
        let mut info = vec![0u8; 128];
        put32(&mut info, 0, 1);
        let entry = link(&info, Some("sys_enter".into()), &cgroups, &names);
        assert_eq!(entry["type"], "raw_tracepoint");
        assert_eq!(entry["target"], "sys_enter");
    }

    #[test]
    fn objects_from_fdinfo() {
        assert_eq!(
            object_of("pos:\t0\nlink_type:\tcgroup\nlink_id:\t9\nprog_tag:\tab\nprog_id:\t42\n"),
            Some(("link", 9))
        );
        assert_eq!(object_of("map_type:\t27\nmap_id:\t3\n"), Some(("map", 3)));
        assert_eq!(
            object_of("prog_type:\t29\nprog_id:\t42\n"),
            Some(("program", 42))
        );
        assert_eq!(object_of("pos:\t0\n"), None);
    }
}
