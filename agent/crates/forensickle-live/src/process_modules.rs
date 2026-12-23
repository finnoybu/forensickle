//! The modules each running process has loaded.
//!
//! A process is its program and every library loaded into it. A library
//! that does not belong is how code is run inside a trusted process: one
//! loaded from a user's folder or a temporary one, one with a system
//! library's name in the wrong place, one in only a single process. This
//! is the list Windows itself keeps for each process at the moment of
//! collection. On a Mac it is every file the kernel has mapped into the
//! process: its program, the libraries it loaded, and the files of data
//! it reads as memory (fonts, caches, databases).
//!
//! One entry for each module of each process, the program itself first.
//! A process whose modules are refused (a protected process, one that
//! exited meanwhile) has one entry, with the reason. The idle and System
//! processes, which have none, are left out.
//!
//! Entry fields:
//!   pid                  the process
//!   process_name         its program's name
//!   order                the module's place in the process's list, from 0
//!   module_name          the module's file name
//!   module_path          where it was loaded from
//!   base                 where it is in the process's memory
//!   size                 how much of it, in bytes; on a Mac, of all its
//!                        parts together
//!   error                why the modules could not be listed
//!
//! On Linux it is every file mapped into the process, from
//! `/proc/<pid>/maps`, put together as on a Mac. A file deleted after it
//! was mapped keeps the name it had, with ` (deleted)` after it as the
//! kernel writes it, and code run from memory with no file behind it is
//! named `/memfd:` and the name its program gave. Kernel threads, which
//! have no memory of their own, are left out.
//!
//! The libraries of macOS itself are not files of their own: they are
//! kept together in the shared cache, and a process that uses them has
//! the cache's files mapped, which is what is named. A library that is
//! not Apple's is a file and is named.
//!
//! This is what the process says it has loaded. Code put into a process
//! without being loaded as a module, or a module unlinked from the list,
//! is not here; that takes a reading of memory.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct ProcessModules;

const FIELDS: [&str; 8] = [
    "pid",
    "process_name",
    "order",
    "module_name",
    "module_path",
    "base",
    "size",
    "error",
];

/// A module as Windows lists it.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
}

fn blank(pid: u32, name: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("pid".into(), json!(pid));
    entry.insert("process_name".into(), json!(name));
    entry
}

/// The entries for one process, from its modules or the reason there are
/// none to give.
fn entries(pid: u32, name: &str, modules: Result<Vec<Module>, String>, out: &mut Vec<Value>) {
    match modules {
        Ok(modules) => {
            for (order, module) in modules.iter().enumerate() {
                let mut entry = blank(pid, name);
                entry.insert("order".into(), json!(order));
                entry.insert("module_name".into(), json!(module.name));
                entry.insert("module_path".into(), json!(module.path));
                entry.insert("base".into(), json!(format!("0x{:016x}", module.base)));
                entry.insert("size".into(), json!(module.size));
                out.push(Value::Object(entry));
            }
        }
        Err(why) => {
            let mut entry = blank(pid, name);
            entry.insert("error".into(), json!(why));
            out.push(Value::Object(entry));
        }
    }
}

impl LiveCollector for ProcessModules {
    fn artifact_id(&self) -> &'static str {
        "process_modules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let processes = crate::win::list(false)
                .map_err(|e| LiveError::Failed(format!("cannot list processes: {e}")))?;
            crate::win_modules::allow_system_processes();
            let mut out = Vec::new();
            for process in &processes {
                // The idle process and System are not programs with modules.
                if process.pid == 0 || process.pid == 4 {
                    continue;
                }
                let modules = crate::win_modules::modules(process.pid).map_err(|e| e.to_string());
                entries(process.pid, &process.name, modules, &mut out);
            }
            Ok(out)
        }
        #[cfg(target_os = "macos")]
        {
            let mut out = Vec::new();
            for (pid, name, modules) in crate::mac_modules::all().map_err(LiveError::Failed)? {
                entries(pid, &name, modules, &mut out);
            }
            Ok(out)
        }
        #[cfg(target_os = "linux")]
        {
            let mut out = Vec::new();
            for (pid, name, modules) in linux_all().map_err(LiveError::Failed)? {
                entries(pid, &name, modules, &mut out);
            }
            Ok(out)
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        Err(LiveError::Failed(
            "modules are only listed on Windows, macOS and Linux".into(),
        ))
    }
}

/// The files in a Linux process's `maps`: each line is an address range,
/// the access, an offset, the device, the inode and, for what has a file
/// behind it, the file's path. Memory with no file (`[heap]`, `[stack]`,
/// one with no name) is passed over.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn linux_modules(maps: &str) -> Vec<Module> {
    let mut regions = Vec::new();
    for line in maps.lines() {
        let mut fields = line.splitn(6, ' ');
        let range = fields.next().unwrap_or("");
        let path = fields.nth(4).map(str::trim_start).unwrap_or("");
        if !path.starts_with('/') {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        regions.push(crate::mac_modules::Region {
            address: start,
            size: end.saturating_sub(start),
            path: path.to_string(),
        });
    }
    crate::mac_modules::together(regions)
}

/// Every process of this machine with the files mapped into it.
#[cfg(target_os = "linux")]
fn linux_all() -> Result<Vec<crate::mac_modules::Listed>, String> {
    let listing =
        std::fs::read_dir("/proc").map_err(|why| format!("/proc could not be read: {why}"))?;
    let mut pids: Vec<u32> = listing
        .flatten()
        .filter_map(|item| item.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    let mut out = Vec::new();
    for pid in pids {
        let folder = std::path::PathBuf::from(format!("/proc/{pid}"));
        let name = std::fs::read_to_string(folder.join("comm"))
            .map(|name| name.trim_end().to_string())
            .unwrap_or_default();
        match std::fs::read_to_string(folder.join("maps")) {
            // A kernel thread has no memory of its own to map files into.
            Ok(maps) if maps.is_empty() => continue,
            Ok(maps) => out.push((pid, name, Ok(linux_modules(&maps)))),
            // Gone since the list was read.
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => continue,
            Err(why) => out.push((
                pid,
                name,
                Err(format!("its memory map could not be read: {why}")),
            )),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_linux_processs_files_are_read_from_its_maps() {
        let maps = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 fd:01 1048601                    /usr/bin/editor
55d0c0a20000-55d0c0a80000 r-xp 00020000 fd:01 1048601                    /usr/bin/editor
55d0c1a00000-55d0c1a21000 rw-p 00000000 00:00 0                          [heap]
7f1a20000000-7f1a20001000 r-xp 00000000 00:01 2049                       /memfd:payload (deleted)
7f1a30000000-7f1a30200000 r-xp 00000000 fd:01 131300                     /tmp/.x/libhelper.so (deleted)
7f1a40000000-7f1a40028000 r--p 00000000 fd:01 131080                     /usr/lib/x86_64-linux-gnu/libc.so.6
7f1a40028000-7f1a401bd000 r-xp 00028000 fd:01 131080                     /usr/lib/x86_64-linux-gnu/libc.so.6
7f1a50000000-7f1a50001000 rw-p 00000000 00:00 0 
7ffd10000000-7ffd10021000 rw-p 00000000 00:00 0                          [stack]
";
        let mut out = Vec::new();
        entries(1234, "editor", Ok(linux_modules(maps)), &mut out);
        forensickle_parsers::assert_declared_fields("process_modules", &FIELDS, &out);
        let named: Vec<(&str, &str, u64)> = out
            .iter()
            .map(|e| {
                (
                    e["module_name"].as_str().unwrap(),
                    e["module_path"].as_str().unwrap(),
                    e["size"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("editor", "/usr/bin/editor", 0x80000),
                ("memfd:payload (deleted)", "/memfd:payload (deleted)", 0x1000),
                (
                    "libhelper.so (deleted)",
                    "/tmp/.x/libhelper.so (deleted)",
                    0x200000
                ),
                ("libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6", 0x1bd000),
            ]
        );
        assert_eq!(out[0]["base"], "0x000055d0c0a00000");
    }

    #[test]
    fn each_module_is_an_entry_and_a_refusal_is_one_too() {
        let mut out = Vec::new();
        entries(
            4242,
            "editor.exe",
            Ok(vec![
                Module {
                    name: "editor.exe".into(),
                    path: r"C:\Program Files\Example\editor.exe".into(),
                    base: 0x7ff6_1000_0000,
                    size: 0x12000,
                },
                Module {
                    name: "version.dll".into(),
                    path: r"C:\Users\analyst\AppData\Local\Temp\version.dll".into(),
                    base: 0x7ffb_2000_0000,
                    size: 0x8000,
                },
            ]),
            &mut out,
        );
        entries(
            640,
            "lsass.exe",
            Err("Access is denied. (os error 5)".into()),
            &mut out,
        );
        forensickle_parsers::assert_declared_fields("process_modules", &FIELDS, &out);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["order"], 0);
        assert_eq!(out[0]["module_name"], "editor.exe");
        assert_eq!(out[0]["base"], "0x00007ff610000000");
        assert_eq!(out[1]["order"], 1);
        assert_eq!(
            out[1]["module_path"],
            r"C:\Users\analyst\AppData\Local\Temp\version.dll"
        );
        assert_eq!(out[1]["size"], 0x8000);
        assert_eq!(out[1]["error"], Value::Null);
        assert_eq!(out[2]["pid"], 640);
        assert_eq!(out[2]["process_name"], "lsass.exe");
        assert_eq!(out[2]["module_name"], Value::Null);
        assert_eq!(out[2]["error"], "Access is denied. (os error 5)");
    }
}
