//! What a Mac says of itself while it runs: what it is, what is
//! mounted on it, and which files its programs have open. Asked of the
//! kernel, so nothing is run and no file is read but the link that
//! names the time zone.
//!
//! `system_info`: one entry for each fact, as on Windows: `category`
//! (`system`, `hardware` or `time`), `name` and `value`. The facts are
//! the version and build of macOS, the kernel's version, the host's
//! name, when it started (`boot_time`, UTC epoch milliseconds), the
//! identifiers of the machine and of this start, whether it started in
//! safe mode, its model, processor, cores and memory, and its time
//! zone.
//!
//! `mount_info`: one entry for each mounted volume.
//!   mount_point, device   where it is mounted and what from
//!   fs_type               `apfs`, `hfs`, `msdos`, `exfat`, `smbfs`, ...
//!   read_only, flags, flags_raw
//!                         how it is mounted, by name and as the number
//!   block_size, total_bytes, free_bytes, available_bytes, files,
//!   free_files            its size and how much of it is free
//!   owner_id, owner       who mounted it
//!   fs_id                 the kernel's identifier of the volume
//!
//! `open_files`: one entry for each thing each process has open.
//!   pid, process_name     whose it is
//!   fd, fd_type           its number in the process, and what it is:
//!                         `file`, `socket`, `pipe`, `kqueue`,
//!                         `shared_memory`, `semaphore`, `fsevents`,
//!                         `net_policy`, `channel`, `nexus`
//!   path                  of a file, where it is
//!   access                `read`, `write` or `read_write`
//!   offset, size, inode, device
//!                         of a file: how far into it the process is,
//!                         how long it is, and which file it is on which
//!                         volume
//! A process that may not be asked gives no entries, so without root
//! this is the collecting user's own processes.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const INFO_FIELDS: [&str; 3] = ["category", "name", "value"];

pub struct SystemInfo;

impl LiveCollector for SystemInfo {
    fn artifact_id(&self) -> &'static str {
        "system_info"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INFO_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(facts(&native::facts()))
    }
}

/// An entry for each fact that has a value.
fn facts(found: &[(&str, &str, Value)]) -> Vec<Value> {
    found
        .iter()
        .filter(|(_, _, value)| !value.is_null())
        .map(|(category, name, value)| json!({"category": category, "name": name, "value": value}))
        .collect()
}

/// The zone a link to a zone's file names: what follows `zoneinfo/`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn zone_of(link: &str) -> Option<&str> {
    let (_, zone) = link.rsplit_once("zoneinfo/")?;
    (!zone.is_empty()).then_some(zone)
}

const MOUNT_FIELDS: [&str; 15] = [
    "mount_point",
    "device",
    "fs_type",
    "read_only",
    "flags",
    "flags_raw",
    "block_size",
    "total_bytes",
    "free_bytes",
    "available_bytes",
    "files",
    "free_files",
    "owner_id",
    "owner",
    "fs_id",
];

/// A mounted volume, as the kernel gives it.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Default)]
struct Mounted {
    mount_point: String,
    device: String,
    fs_type: String,
    flags: u32,
    block_size: u64,
    blocks: u64,
    free_blocks: u64,
    available_blocks: u64,
    files: u64,
    free_files: u64,
    owner_id: u32,
    owner: Option<String>,
    fs_id: [i32; 2],
}

/// The names of the bits of a mount's flags, from `sys/mount.h`.
const MOUNT_FLAGS: [(u32, &str); 20] = [
    (0x0000_0001, "read_only"),
    (0x0000_0002, "synchronous"),
    (0x0000_0004, "no_exec"),
    (0x0000_0008, "no_suid"),
    (0x0000_0010, "no_dev"),
    (0x0000_0020, "union"),
    (0x0000_0040, "async"),
    (0x0000_0080, "content_protection"),
    (0x0000_0100, "exported"),
    (0x0000_0200, "removable"),
    (0x0000_0400, "quarantine"),
    (0x0000_1000, "local"),
    (0x0000_2000, "quota"),
    (0x0000_4000, "root"),
    (0x0010_0000, "hidden"),
    (0x0040_0000, "automounted"),
    (0x0080_0000, "journaled"),
    (0x0100_0000, "no_user_xattr"),
    (0x1000_0000, "no_atime"),
    (0x4000_0000, "snapshot"),
];

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn mount_entry(mounted: &Mounted) -> Value {
    let flags: Vec<&str> = MOUNT_FLAGS
        .iter()
        .filter(|(bit, _)| mounted.flags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    json!({
        "mount_point": mounted.mount_point,
        "device": mounted.device,
        "fs_type": mounted.fs_type,
        "read_only": mounted.flags & 1 != 0,
        "flags": flags,
        "flags_raw": mounted.flags,
        "block_size": mounted.block_size,
        "total_bytes": mounted.blocks.saturating_mul(mounted.block_size),
        "free_bytes": mounted.free_blocks.saturating_mul(mounted.block_size),
        "available_bytes": mounted.available_blocks.saturating_mul(mounted.block_size),
        "files": mounted.files,
        "free_files": mounted.free_files,
        "owner_id": mounted.owner_id,
        "owner": mounted.owner,
        "fs_id": format!("{:08x}{:08x}", mounted.fs_id[0], mounted.fs_id[1]),
    })
}

pub struct MountInfo;

impl LiveCollector for MountInfo {
    fn artifact_id(&self) -> &'static str {
        "mount_info"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &MOUNT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::mounts()
    }
}

const OPEN_FIELDS: [&str; 10] = [
    "pid",
    "process_name",
    "fd",
    "fd_type",
    "path",
    "access",
    "offset",
    "size",
    "inode",
    "device",
];

/// What a number of a kind of open thing is called, from
/// `sys/proc_info.h`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn fd_type(kind: u32) -> String {
    match kind {
        0 => "appletalk",
        1 => "file",
        2 => "socket",
        3 => "shared_memory",
        4 => "semaphore",
        5 => "kqueue",
        6 => "pipe",
        7 => "fsevents",
        9 => "net_policy",
        10 => "channel",
        11 => "nexus",
        other => return other.to_string(),
    }
    .to_string()
}

/// How a file was opened, from the two lowest bits of its flags.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn access(open_flags: u32) -> Option<&'static str> {
    match open_flags & 3 {
        1 => Some("read"),
        2 => Some("write"),
        3 => Some("read_write"),
        _ => None,
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn open_entry(pid: i32, process: Option<&str>, fd: i32, kind: u32) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in OPEN_FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("pid".into(), json!(pid));
    entry.insert("process_name".into(), json!(process));
    entry.insert("fd".into(), json!(fd));
    entry.insert("fd_type".into(), json!(fd_type(kind)));
    entry
}

pub struct OpenFiles;

impl LiveCollector for OpenFiles {
    fn artifact_id(&self) -> &'static str {
        "open_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &OPEN_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        self.collect_each(&mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn streamed(&self) -> bool {
        true
    }

    fn collect_each(
        &self,
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        native::open_files(sink)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn facts() -> Vec<(&'static str, &'static str, Value)> {
        Vec::new()
    }

    pub fn mounts() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }

    pub fn open_files(_: &mut dyn FnMut(Value) -> Result<(), LiveError>) -> Result<(), LiveError> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::{CStr, CString};
    use std::mem::{size_of, zeroed};

    use super::*;

    /// What the kernel has under a name, as bytes.
    fn sysctl(name: &str) -> Option<Vec<u8>> {
        let name = CString::new(name).ok()?;
        let mut size = 0usize;
        // SAFETY: with no buffer the call only says how much there is.
        let asked = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if asked != 0 || size == 0 {
            return None;
        }
        let mut bytes = vec![0u8; size];
        // SAFETY: the buffer is `size` bytes, and the call writes no more.
        let read = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (read == 0).then(|| {
            bytes.truncate(size);
            bytes
        })
    }

    fn text(name: &str) -> Value {
        let found = sysctl(name).map(|bytes| {
            let end = bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        });
        json!(found.filter(|text| !text.is_empty()))
    }

    fn number(name: &str) -> Value {
        match sysctl(name).as_deref() {
            Some(&[a, b, c, d]) => json!(u32::from_ne_bytes([a, b, c, d])),
            Some(&[a, b, c, d, e, f, g, h]) => json!(u64::from_ne_bytes([a, b, c, d, e, f, g, h])),
            _ => Value::Null,
        }
    }

    pub fn facts() -> Vec<(&'static str, &'static str, Value)> {
        // `kern.boottime` is a `timeval`: seconds and microseconds.
        let started = sysctl("kern.boottime")
            .filter(|bytes| bytes.len() >= 12)
            .map(|bytes| {
                let seconds = i64::from_ne_bytes(bytes[..8].try_into().unwrap_or_default());
                let micros = i32::from_ne_bytes(bytes[8..12].try_into().unwrap_or_default());
                seconds * 1000 + i64::from(micros) / 1000
            });
        let zone = std::fs::read_link("/etc/localtime")
            .ok()
            .and_then(|link| zone_of(&link.to_string_lossy()).map(str::to_string));
        vec![
            ("system", "os_name", json!("macOS")),
            ("system", "os_version", text("kern.osproductversion")),
            ("system", "os_build", text("kern.osversion")),
            ("system", "kernel_release", text("kern.osrelease")),
            ("system", "kernel_version", text("kern.version")),
            ("system", "hostname", text("kern.hostname")),
            ("system", "boot_time", json!(started)),
            ("system", "boot_session_uuid", text("kern.bootsessionuuid")),
            ("system", "safe_boot", number("kern.safeboot")),
            ("hardware", "hardware_uuid", text("kern.uuid")),
            ("hardware", "model", text("hw.model")),
            ("hardware", "architecture", text("hw.machine")),
            ("hardware", "cpu", text("machdep.cpu.brand_string")),
            ("hardware", "cpu_count", number("hw.ncpu")),
            ("hardware", "physical_cpu_count", number("hw.physicalcpu")),
            ("hardware", "memory_bytes", number("hw.memsize")),
            ("time", "time_zone", json!(zone)),
        ]
    }

    fn name_of(bytes: &[libc::c_char]) -> String {
        // SAFETY: the kernel ends each of these names with a zero byte
        // within the array.
        unsafe { CStr::from_ptr(bytes.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    pub fn mounts() -> Result<Vec<Value>, LiveError> {
        // SAFETY: with no buffer the call only says how many there are.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if count < 0 {
            return Err(LiveError::Failed(
                "the mounted volumes could not be listed".into(),
            ));
        }
        // Room for a few more, should one be mounted meanwhile.
        let room = count as usize + 8;
        // SAFETY: `statfs` is plain data, and all zeroes is a value of it.
        let mut table: Vec<libc::statfs> = vec![unsafe { zeroed() }; room];
        let bytes = (room * size_of::<libc::statfs>()) as libc::c_int;
        // SAFETY: the buffer is `bytes` long, and the call fills no more.
        let filled = unsafe { libc::getfsstat(table.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        if filled < 0 {
            return Err(LiveError::Failed(
                "the mounted volumes could not be read".into(),
            ));
        }
        table.truncate(filled as usize);
        Ok(table
            .iter()
            .map(|one| {
                mount_entry(&Mounted {
                    mount_point: name_of(&one.f_mntonname),
                    device: name_of(&one.f_mntfromname),
                    fs_type: name_of(&one.f_fstypename),
                    flags: one.f_flags,
                    block_size: u64::from(one.f_bsize),
                    blocks: one.f_blocks,
                    free_blocks: one.f_bfree,
                    available_blocks: one.f_bavail,
                    files: one.f_files,
                    free_files: one.f_ffree,
                    owner_id: one.f_owner,
                    owner: crate::processes::name_of_user(one.f_owner),
                    // SAFETY: `fsid_t` is two 32-bit numbers.
                    fs_id: unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(one.f_fsid) },
                })
            })
            .collect())
    }

    /// `struct proc_fileinfo` of `sys/proc_info.h`.
    #[repr(C)]
    struct FileInfo {
        open_flags: u32,
        status: u32,
        offset: i64,
        kind: i32,
        guard_flags: u32,
    }

    /// `struct vnode_fdinfowithpath`.
    #[repr(C)]
    struct FileWithPath {
        file: FileInfo,
        vnode: libc::vnode_info_path,
    }

    const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;

    pub fn open_files(
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        // SAFETY: with no buffer the call only says how many there are.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return Err(LiveError::Failed(
                "the processes could not be listed".into(),
            ));
        }
        let mut pids = vec![0 as libc::pid_t; count as usize + 64];
        let bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: the buffer is `bytes` long, and the call fills no more.
        let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        pids.truncate(filled.max(0) as usize);
        pids.sort_unstable();
        for pid in pids {
            // SAFETY: with no buffer the call only says how much there is.
            let size = unsafe {
                libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
            };
            if size <= 0 {
                continue;
            }
            let room = size as usize / size_of::<libc::proc_fdinfo>() + 16;
            // SAFETY: `proc_fdinfo` is two numbers, and zero is a value of each.
            let mut open: Vec<libc::proc_fdinfo> = vec![unsafe { zeroed() }; room];
            let bytes = (room * size_of::<libc::proc_fdinfo>()) as libc::c_int;
            // SAFETY: the buffer is `bytes` long, and the call fills no more.
            let filled = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    open.as_mut_ptr().cast(),
                    bytes,
                )
            };
            if filled <= 0 {
                continue;
            }
            open.truncate(filled as usize / size_of::<libc::proc_fdinfo>());
            let mut name = [0u8; 256];
            // SAFETY: the buffer is as long as the call is told.
            let length =
                unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
            let process = (length > 0)
                .then(|| String::from_utf8_lossy(&name[..length as usize]).into_owned());
            for one in open {
                let mut entry = open_entry(pid, process.as_deref(), one.proc_fd, one.proc_fdtype);
                if one.proc_fdtype == libc::PROX_FDTYPE_VNODE as u32 {
                    // SAFETY: the structure is plain data, and all zeroes is a value of it.
                    let mut info: FileWithPath = unsafe { zeroed() };
                    let size = size_of::<FileWithPath>() as libc::c_int;
                    // SAFETY: the buffer is `size` bytes, and the call fills no more.
                    let read = unsafe {
                        libc::proc_pidfdinfo(
                            pid,
                            one.proc_fd,
                            PROC_PIDFDVNODEPATHINFO,
                            (&mut info as *mut FileWithPath).cast(),
                            size,
                        )
                    };
                    if read == size {
                        let path = name_of(info.vnode.vip_path.as_flattened());
                        let stat = &info.vnode.vip_vi.vi_stat;
                        entry.insert("path".into(), json!((!path.is_empty()).then_some(path)));
                        entry.insert("access".into(), json!(access(info.file.open_flags)));
                        entry.insert("offset".into(), json!(info.file.offset));
                        entry.insert("size".into(), json!(stat.vst_size));
                        entry.insert("inode".into(), json!(stat.vst_ino));
                        entry.insert("device".into(), json!(stat.vst_dev));
                    }
                }
                sink(Value::Object(entry))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fact_with_no_value_is_left_out() {
        let entries = facts(&[
            ("system", "os_version", json!("14.3")),
            ("hardware", "cpu", Value::Null),
            ("hardware", "cpu_count", json!(8)),
        ]);
        forensickle_parsers::assert_declared_fields("system_info", &INFO_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            json!({"category": "system", "name": "os_version", "value": "14.3"})
        );
        assert_eq!(entries[1]["value"], 8);
    }

    #[test]
    fn a_zone_is_what_follows_zoneinfo_in_the_link() {
        assert_eq!(
            zone_of("/var/db/timezone/zoneinfo/Europe/Oslo"),
            Some("Europe/Oslo")
        );
        assert_eq!(zone_of("/usr/share/zoneinfo/UTC"), Some("UTC"));
        assert_eq!(zone_of("/etc/somewhere"), None);
    }

    #[test]
    fn a_mounted_volume_says_how_it_is_mounted_and_how_full_it_is() {
        let entry = mount_entry(&Mounted {
            mount_point: "/Volumes/Stick".into(),
            device: "/dev/disk4s1".into(),
            fs_type: "exfat".into(),
            flags: 0x0000_1000 | 0x0000_0200 | 0x0000_0008 | 0x0000_0001,
            block_size: 4096,
            blocks: 1000,
            free_blocks: 250,
            available_blocks: 200,
            files: 10,
            free_files: 4,
            owner_id: 501,
            owner: Some("ada".into()),
            fs_id: [0x0100_0012, 0x1c],
        });
        forensickle_parsers::assert_declared_fields(
            "mount_info",
            &MOUNT_FIELDS,
            std::slice::from_ref(&entry),
        );
        assert_eq!(entry["mount_point"], "/Volumes/Stick");
        assert_eq!(entry["read_only"], true);
        assert_eq!(
            entry["flags"],
            json!(["read_only", "no_suid", "removable", "local"])
        );
        assert_eq!(entry["total_bytes"], 4_096_000);
        assert_eq!(
            (&entry["free_bytes"], &entry["available_bytes"]),
            (&json!(1_024_000), &json!(819_200))
        );
        assert_eq!(entry["owner"], "ada");
        assert_eq!(entry["fs_id"], "010000120000001c");
    }

    #[test]
    fn an_open_thing_is_named_by_its_kind() {
        let entry = Value::Object(open_entry(42, Some("notes"), 3, 1));
        forensickle_parsers::assert_declared_fields(
            "open_files",
            &OPEN_FIELDS,
            std::slice::from_ref(&entry),
        );
        assert_eq!((&entry["pid"], &entry["fd"]), (&json!(42), &json!(3)));
        assert_eq!(entry["fd_type"], "file");
        assert_eq!(entry["path"], Value::Null);
        assert_eq!(fd_type(6), "pipe");
        assert_eq!(fd_type(40), "40");
        assert_eq!(
            (access(1), access(2), access(3), access(0)),
            (Some("read"), Some("write"), Some("read_write"), None)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_says_what_it_is_and_what_this_test_has_open() {
        let found = SystemInfo.collect().unwrap();
        forensickle_parsers::assert_declared_fields("system_info", &INFO_FIELDS, &found);
        let named = |name: &str| {
            found
                .iter()
                .find(|e| e["name"] == name)
                .map(|e| e["value"].clone())
        };
        assert!(named("os_version").is_some_and(|v| v.is_string()));
        assert!(named("boot_time").is_some_and(|v| v.as_i64().unwrap_or(0) > 1_500_000_000_000));
        assert!(named("memory_bytes").is_some_and(|v| v.as_u64().unwrap_or(0) > 1 << 30));
        let mounts = MountInfo.collect().unwrap();
        forensickle_parsers::assert_declared_fields("mount_info", &MOUNT_FIELDS, &mounts);
        let root = mounts
            .iter()
            .find(|m| m["mount_point"] == "/")
            .expect("the root volume");
        assert_eq!(root["fs_type"], "apfs");
        assert!(root["total_bytes"].as_u64().unwrap() > 0);
        // A file this test has open is among what is found, by its path.
        let path = std::env::temp_dir().join(format!("fs-open-{}", std::process::id()));
        let held = std::fs::File::create(&path).unwrap();
        let open = OpenFiles.collect().unwrap();
        forensickle_parsers::assert_declared_fields("open_files", &OPEN_FIELDS, &open);
        let ours = std::process::id();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let seen = open
            .iter()
            .find(|e| e["pid"] == ours && e["path"].as_str().is_some_and(|p| p.ends_with(&name)));
        drop(held);
        let _ = std::fs::remove_file(&path);
        let seen = seen.expect("the file this test has open");
        assert_eq!(
            (&seen["fd_type"], &seen["access"]),
            (&json!("file"), &json!("write"))
        );
    }

    /// Prints counts of what this Mac gives: for looking by hand.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn dump() {
        let facts = SystemInfo.collect().unwrap();
        println!(
            "system_info: {} facts: {:?}",
            facts.len(),
            facts
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        let mounts = MountInfo.collect().unwrap();
        let mut kinds = std::collections::BTreeMap::new();
        for mount in &mounts {
            *kinds
                .entry(mount["fs_type"].as_str().unwrap().to_string())
                .or_insert(0) += 1;
        }
        println!("mount_info: {} volumes {kinds:?}", mounts.len());
        let open = OpenFiles.collect().unwrap();
        let mut kinds = std::collections::BTreeMap::new();
        let mut pids = std::collections::BTreeSet::new();
        for one in &open {
            *kinds
                .entry(one["fd_type"].as_str().unwrap().to_string())
                .or_insert(0) += 1;
            pids.insert(one["pid"].as_i64());
        }
        let pathed = open.iter().filter(|e| e["path"].is_string()).count();
        println!(
            "open_files: {} entries of {} processes, {pathed} with a path, {kinds:?}",
            open.len(),
            pids.len()
        );
    }
}
