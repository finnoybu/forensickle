//! What a Linux machine says of itself while it runs, and which files
//! its programs have open. Read from `/proc`, `/sys` and `/etc`; nothing
//! is run.
//!
//! `system_info`: one entry for each fact, as on macOS and Windows:
//! `category` (`system`, `hardware` or `time`), `name` and `value`.
//!   system    os_name, os_version, os_pretty_name, os_id, os_codename
//!             (from `/etc/os-release`), kernel_release, kernel_version,
//!             hostname, boot_time (UTC epoch ms), boot_id (this start's
//!             identifier), machine_id (`/etc/machine-id`)
//!   hardware  vendor, model, hardware_uuid (the firmware's; root only),
//!             architecture, cpu, cpu_count (logical), physical_cpu_count
//!             (cores), memory_bytes
//!   time      time_zone (what `/etc/localtime` links to, else
//!             `/etc/timezone`): the zone the machine's own clock times,
//!             such as apt's and dpkg's logs, are in
//!
//! `open_files`: one entry for each thing each process has open.
//!   pid, process_name     whose it is
//!   fd                    its number in the process
//!   fd_type               `file`, `socket`, `pipe`, `anon_inode` (an
//!                         event, timer or other kernel object) or `other`
//!   path                  what the kernel names it: a file's path, or
//!                         `socket:[inode]`, `pipe:[inode]`,
//!                         `anon_inode:[eventfd]`, as written
//!   deleted               true for a file removed while it is open: the
//!                         kernel adds ` (deleted)` to its path, which is
//!                         given without it. Its content can still be read
//!                         through the process while it runs
//!   access                `read`, `write` or `read_write`
//!   offset, size, inode, device
//!                         how far in the process is, and of a file its
//!                         length, inode and the device it is on
//! A process that may not be asked gives no entries, so without root this
//! is the collecting user's own processes.
//!
//! `process_environment`: what each running process was given when it
//! was started, from `/proc/<pid>/environ`, as on macOS. A variable is how
//! a program is told to load a library that is not its own (`LD_PRELOAD`),
//! to send what it fetches through another machine, or where to look for
//! the programs it runs. One entry for each variable of each process, in
//! the order kept; a process the kernel will not give has one, with the
//! reason. A process that has none (the kernel's own) has no entries.
//!   pid, process_name
//!   variable, value
//!   error
//! What is read is the part of the process's memory its variables were
//! put in as it started. A variable the program set or changed later is
//! not there, and a program can write over that part: some (`sshd`,
//! `postgres`) write the name they show in the process list across it.
//! Text with no `=` in it is given whole as `variable`, with no `value`.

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
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INFO_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(facts(&Sources::read()))
    }
}

/// The text of what the facts are read from: each `None` where it cannot
/// be read.
#[derive(Default)]
struct Sources {
    os_release: Option<String>,
    osrelease: Option<String>,
    version: Option<String>,
    hostname: Option<String>,
    stat: Option<String>,
    boot_id: Option<String>,
    machine_id: Option<String>,
    vendor: Option<String>,
    model: Option<String>,
    product_uuid: Option<String>,
    architecture: Option<String>,
    cpuinfo: Option<String>,
    meminfo: Option<String>,
    localtime_link: Option<String>,
    timezone: Option<String>,
}

impl Sources {
    fn read() -> Sources {
        let text = |path: &str| std::fs::read_to_string(path).ok();
        Sources {
            os_release: text("/etc/os-release").or_else(|| text("/usr/lib/os-release")),
            osrelease: text("/proc/sys/kernel/osrelease"),
            version: text("/proc/sys/kernel/version"),
            hostname: text("/proc/sys/kernel/hostname"),
            stat: text("/proc/stat"),
            boot_id: text("/proc/sys/kernel/random/boot_id"),
            machine_id: text("/etc/machine-id"),
            vendor: text("/sys/class/dmi/id/sys_vendor"),
            model: text("/sys/class/dmi/id/product_name"),
            product_uuid: text("/sys/class/dmi/id/product_uuid"),
            architecture: architecture(),
            cpuinfo: text("/proc/cpuinfo"),
            meminfo: text("/proc/meminfo"),
            localtime_link: std::fs::read_link("/etc/localtime")
                .ok()
                .map(|link| link.display().to_string()),
            timezone: text("/etc/timezone"),
        }
    }
}

/// The machine's architecture as the kernel names it (`x86_64`).
fn architecture() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: uname fills the struct it is given, zeroed here.
        let mut name: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut name) } == 0 {
            let bytes: Vec<u8> = name
                .machine
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8)
                .collect();
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    None
}

/// A value of `/etc/os-release`: `KEY=value`, quoted or not.
fn os_release_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim() == key).then(|| {
            let value = value.trim();
            let unquoted = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            unquoted.replace("\\\"", "\"").replace("\\\\", "\\")
        })
    })
}

/// What a line of `/proc/cpuinfo` or `/proc/meminfo` gives for its key.
fn colon_value<'t>(text: &'t str, key: &str) -> impl Iterator<Item = &'t str> + 't {
    let key = key.to_string();
    text.lines().filter_map(move |line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == key).then(|| value.trim())
    })
}

/// The zone a link to a zone's file names: what follows `zoneinfo/`.
fn zone_of(link: &str) -> Option<&str> {
    let (_, zone) = link.rsplit_once("zoneinfo/")?;
    (!zone.is_empty()).then_some(zone)
}

fn facts(found: &Sources) -> Vec<Value> {
    let trimmed = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| json!(v))
            .unwrap_or(Value::Null)
    };
    let os = |key: &str| {
        found
            .os_release
            .as_deref()
            .and_then(|text| os_release_value(text, key))
            .map(|v| json!(v))
            .unwrap_or(Value::Null)
    };
    let boot_time = found
        .stat
        .as_deref()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime "))
                .and_then(|s| s.trim().parse::<i64>().ok())
        })
        .map(|seconds| json!(seconds * 1000))
        .unwrap_or(Value::Null);
    let cpuinfo = found.cpuinfo.as_deref().unwrap_or_default();
    let cpu = colon_value(cpuinfo, "model name")
        .next()
        .map(|v| json!(v))
        .unwrap_or(Value::Null);
    let logical = colon_value(cpuinfo, "processor").count();
    // A core is a physical package and a core number in it.
    let packages: Vec<&str> = colon_value(cpuinfo, "physical id").collect();
    let cores: Vec<&str> = colon_value(cpuinfo, "core id").collect();
    let mut physical: Vec<(&str, &str)> = packages.into_iter().zip(cores).collect();
    physical.sort_unstable();
    physical.dedup();
    let memory = found
        .meminfo
        .as_deref()
        .and_then(|text| colon_value(text, "MemTotal").next())
        .and_then(|value| value.trim_end_matches("kB").trim().parse::<u64>().ok())
        .map(|kib| json!(kib * 1024))
        .unwrap_or(Value::Null);
    let zone = found
        .localtime_link
        .as_deref()
        .and_then(zone_of)
        .map(str::to_string)
        .or_else(|| found.timezone.as_deref().map(|z| z.trim().to_string()))
        .filter(|z| !z.is_empty())
        .map(|z| json!(z))
        .unwrap_or(Value::Null);
    let all = [
        ("system", "os_name", os("NAME")),
        ("system", "os_version", os("VERSION_ID")),
        ("system", "os_pretty_name", os("PRETTY_NAME")),
        ("system", "os_id", os("ID")),
        ("system", "os_codename", os("VERSION_CODENAME")),
        ("system", "kernel_release", trimmed(&found.osrelease)),
        ("system", "kernel_version", trimmed(&found.version)),
        ("system", "hostname", trimmed(&found.hostname)),
        ("system", "boot_time", boot_time),
        ("system", "boot_id", trimmed(&found.boot_id)),
        ("system", "machine_id", trimmed(&found.machine_id)),
        ("hardware", "vendor", trimmed(&found.vendor)),
        ("hardware", "model", trimmed(&found.model)),
        ("hardware", "hardware_uuid", trimmed(&found.product_uuid)),
        ("hardware", "architecture", trimmed(&found.architecture)),
        ("hardware", "cpu", cpu),
        (
            "hardware",
            "cpu_count",
            if logical > 0 {
                json!(logical)
            } else {
                Value::Null
            },
        ),
        (
            "hardware",
            "physical_cpu_count",
            if physical.is_empty() {
                Value::Null
            } else {
                json!(physical.len())
            },
        ),
        ("hardware", "memory_bytes", memory),
        ("time", "time_zone", zone),
    ];
    all.into_iter()
        .filter(|(_, _, value)| !value.is_null())
        .map(|(category, name, value)| json!({"category": category, "name": name, "value": value}))
        .collect()
}

// ------------------------------------------------------------ open files

const OPEN_FIELDS: [&str; 11] = [
    "pid",
    "process_name",
    "fd",
    "fd_type",
    "path",
    "deleted",
    "access",
    "offset",
    "size",
    "inode",
    "device",
];

pub struct OpenFiles;

impl LiveCollector for OpenFiles {
    fn artifact_id(&self) -> &'static str {
        "open_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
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
        let processes = std::fs::read_dir("/proc")
            .map_err(|error| LiveError::Failed(format!("/proc cannot be listed: {error}")))?;
        let mut pids: Vec<i32> = processes
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        for pid in pids {
            let base = format!("/proc/{pid}");
            let name = std::fs::read_to_string(format!("{base}/comm"))
                .ok()
                .map(|n| n.trim_end_matches('\n').to_string());
            // A process gone, or not ours to ask: nothing of it.
            let Ok(fds) = std::fs::read_dir(format!("{base}/fd")) else {
                continue;
            };
            let mut numbers: Vec<i32> = fds
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                .collect();
            numbers.sort_unstable();
            for fd in numbers {
                let link = format!("{base}/fd/{fd}");
                let Ok(target) = std::fs::read_link(&link) else {
                    continue;
                };
                let target = target.display().to_string();
                let info = std::fs::read_to_string(format!("{base}/fdinfo/{fd}")).ok();
                let metadata = std::fs::metadata(&link).ok();
                // Added to on Unix only, where the metadata says more.
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut entry = open_entry(pid, name.as_deref(), fd, &target, info.as_deref());
                if let Some(metadata) = metadata {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if entry["fd_type"] == "file" {
                            entry.insert("size".into(), json!(metadata.len()));
                        }
                        entry.insert("inode".into(), json!(metadata.ino()));
                        entry.insert("device".into(), json!(metadata.dev()));
                    }
                    #[cfg(not(unix))]
                    let _ = metadata;
                }
                sink(Value::Object(entry))?;
            }
        }
        Ok(())
    }
}

/// What an open thing is, from what the kernel names it.
fn fd_type(target: &str) -> &'static str {
    if target.starts_with('/') {
        "file"
    } else if target.starts_with("socket:") {
        "socket"
    } else if target.starts_with("pipe:") {
        "pipe"
    } else if target.starts_with("anon_inode:") {
        "anon_inode"
    } else {
        "other"
    }
}

/// How it was opened, from the octal `flags:` of its `fdinfo`.
fn access(flags_octal: &str) -> Option<&'static str> {
    let flags = u32::from_str_radix(flags_octal.trim(), 8).ok()?;
    match flags & 3 {
        0 => Some("read"),
        1 => Some("write"),
        2 => Some("read_write"),
        _ => None,
    }
}

fn open_entry(
    pid: i32,
    process: Option<&str>,
    fd: i32,
    target: &str,
    info: Option<&str>,
) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in OPEN_FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    let kind = fd_type(target);
    let (path, deleted) = match target.strip_suffix(" (deleted)") {
        Some(path) if kind == "file" => (path, true),
        _ => (target, false),
    };
    entry.insert("pid".into(), json!(pid));
    entry.insert("process_name".into(), json!(process));
    entry.insert("fd".into(), json!(fd));
    entry.insert("fd_type".into(), json!(kind));
    entry.insert("path".into(), json!(path));
    entry.insert("deleted".into(), json!(deleted));
    if let Some(info) = info {
        let value = |key: &str| {
            info.lines()
                .find_map(|line| line.strip_prefix(key).map(str::trim))
        };
        entry.insert("access".into(), json!(value("flags:").and_then(access)));
        entry.insert(
            "offset".into(),
            json!(value("pos:").and_then(|p| p.parse::<u64>().ok())),
        );
    }
    entry
}

const ENVIRONMENT_FIELDS: [&str; 5] = ["pid", "process_name", "variable", "value", "error"];

pub struct ProcessEnvironment;

impl LiveCollector for ProcessEnvironment {
    fn artifact_id(&self) -> &'static str {
        "process_environment"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ENVIRONMENT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let processes = std::fs::read_dir("/proc")
            .map_err(|error| LiveError::Failed(format!("/proc cannot be listed: {error}")))?;
        let mut pids: Vec<i32> = processes
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        let mut out = Vec::new();
        for pid in pids {
            let base = format!("/proc/{pid}");
            let name = std::fs::read_to_string(format!("{base}/comm"))
                .ok()
                .map(|n| n.trim_end_matches('\n').to_string());
            let found = match std::fs::read(format!("{base}/environ")) {
                Ok(bytes) => Ok(bytes),
                // Gone since it was listed.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) if error.raw_os_error() == Some(3) => continue,
                Err(error) => Err(format!("its variables could not be read: {error}")),
            };
            environment_entries(pid, name.as_deref(), found, &mut out);
        }
        Ok(out)
    }
}

/// An entry for each variable in what `/proc/<pid>/environ` gave: texts
/// ended by a nought, each `name=value`.
fn environment_entries(
    pid: i32,
    process: Option<&str>,
    found: Result<Vec<u8>, String>,
    out: &mut Vec<Value>,
) {
    let mut start = Map::new();
    for field in ENVIRONMENT_FIELDS {
        start.insert(field.to_string(), Value::Null);
    }
    start.insert("pid".into(), json!(pid));
    start.insert("process_name".into(), json!(process));
    let bytes = match found {
        Ok(bytes) => bytes,
        Err(why) => {
            start.insert("error".into(), json!(why));
            out.push(Value::Object(start));
            return;
        }
    };
    for text in bytes.split(|byte| *byte == 0) {
        if text.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(text);
        let mut entry = start.clone();
        match text.split_once('=') {
            Some((name, value)) => {
                entry.insert("variable".into(), json!(name));
                entry.insert("value".into(), json!(value));
            }
            None => {
                entry.insert("variable".into(), json!(text));
            }
        }
        out.push(Value::Object(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_variable_of_each_process_is_an_entry() {
        let mut out = Vec::new();
        environment_entries(
            42,
            Some("example"),
            Ok(
                b"HOME=/home/ada\0LD_PRELOAD=/tmp/odd.so\0EMPTY=\0A=b=c\0sshd: ada [priv]\0\0\0"
                    .to_vec(),
            ),
            &mut out,
        );
        environment_entries(2, Some("kthreadd"), Ok(Vec::new()), &mut out);
        environment_entries(
            1,
            Some("systemd"),
            Err("its variables could not be read: Permission denied (os error 13)".into()),
            &mut out,
        );
        forensickle_parsers::assert_declared_fields(
            "process_environment",
            ProcessEnvironment.fields(),
            &out,
        );
        assert_eq!(out.len(), 6);
        assert_eq!(
            (
                &out[1]["pid"],
                &out[1]["process_name"],
                &out[1]["variable"],
                &out[1]["value"]
            ),
            (
                &json!(42),
                &json!("example"),
                &json!("LD_PRELOAD"),
                &json!("/tmp/odd.so")
            )
        );
        assert_eq!(out[2]["value"], "");
        assert_eq!(
            (&out[3]["variable"], &out[3]["value"]),
            (&json!("A"), &json!("b=c"))
        );
        assert_eq!(
            (&out[4]["variable"], &out[4]["value"]),
            (&json!("sshd: ada [priv]"), &Value::Null)
        );
        assert_eq!(
            (&out[5]["pid"], &out[5]["variable"]),
            (&json!(1), &Value::Null)
        );
        assert!(out[5]["error"]
            .as_str()
            .unwrap()
            .contains("Permission denied"));
    }

    #[test]
    fn the_machines_facts_are_read_from_its_files() {
        let found = Sources {
            os_release: Some(
                "PRETTY_NAME=\"Example Linux 13 (cedar)\"\nNAME=\"Example Linux\"\n\
                 VERSION_ID=\"13\"\nID=example\nVERSION_CODENAME=cedar\n"
                    .into(),
            ),
            osrelease: Some("6.12.0-example\n".into()),
            hostname: Some("host-1\n".into()),
            stat: Some("cpu  1 2 3\nbtime 1709285400\nprocesses 9\n".into()),
            cpuinfo: Some(
                "processor\t: 0\nmodel name\t: Example CPU\nphysical id\t: 0\ncore id\t: 0\n\n\
                 processor\t: 1\nmodel name\t: Example CPU\nphysical id\t: 0\ncore id\t: 0\n\n\
                 processor\t: 2\nmodel name\t: Example CPU\nphysical id\t: 1\ncore id\t: 0\n"
                    .into(),
            ),
            meminfo: Some("MemTotal:       16384 kB\nMemFree: 1 kB\n".into()),
            localtime_link: Some("../usr/share/zoneinfo/America/Chicago".into()),
            timezone: Some("Etc/UTC\n".into()),
            ..Sources::default()
        };
        let entries = facts(&found);
        let get = |name: &str| {
            entries
                .iter()
                .find(|e| e["name"] == name)
                .map(|e| e["value"].clone())
                .unwrap_or(Value::Null)
        };
        assert_eq!(get("os_name"), "Example Linux");
        assert_eq!(get("os_version"), "13");
        assert_eq!(get("os_codename"), "cedar");
        assert_eq!(get("kernel_release"), "6.12.0-example");
        assert_eq!(get("hostname"), "host-1");
        assert_eq!(get("boot_time"), 1_709_285_400_000i64);
        assert_eq!(get("cpu"), "Example CPU");
        assert_eq!(get("cpu_count"), 3);
        assert_eq!(get("physical_cpu_count"), 2);
        assert_eq!(get("memory_bytes"), 16384u64 * 1024);
        assert_eq!(get("time_zone"), "America/Chicago");
        // A fact with nothing to say is not an entry.
        assert_eq!(get("machine_id"), Value::Null);
        assert!(entries.iter().all(|e| !e["value"].is_null()));

        let found = Sources {
            timezone: Some("Etc/UTC\n".into()),
            ..Sources::default()
        };
        assert_eq!(facts(&found)[0]["value"], "Etc/UTC");
    }

    #[test]
    fn each_open_thing_is_told_by_what_the_kernel_names_it() {
        let info = "pos:\t42\nflags:\t0100002\nmnt_id:\t25\n";
        let file = open_entry(
            7,
            Some("example"),
            3,
            "/var/log/x.log (deleted)",
            Some(info),
        );
        assert_eq!(file["fd_type"], "file");
        assert_eq!(file["path"], "/var/log/x.log");
        assert_eq!(file["deleted"], true);
        assert_eq!(file["access"], "read_write");
        assert_eq!(file["offset"], 42);
        let socket = open_entry(7, None, 4, "socket:[12345]", Some("pos:\t0\nflags:\t02\n"));
        assert_eq!(socket["fd_type"], "socket");
        assert_eq!(socket["path"], "socket:[12345]");
        assert_eq!(socket["deleted"], false);
        assert_eq!(socket["access"], "read_write");
        assert_eq!(fd_type("pipe:[1]"), "pipe");
        assert_eq!(fd_type("anon_inode:[eventfd]"), "anon_inode");
        assert_eq!(fd_type("net:[4026531840]"), "other");
        assert_eq!(access("0100000"), Some("read"));
        assert_eq!(access("01"), Some("write"));
        let unread = open_entry(1, None, 0, "/dev/null", None);
        assert_eq!(unread["access"], Value::Null);
        for field in OPEN_FIELDS {
            assert!(file.contains_key(field), "{field}");
        }
    }
}
