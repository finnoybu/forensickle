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
#[cfg_attr(not(any(windows, target_os = "macos", test)), allow(dead_code))]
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
        &[Platform::Windows, Platform::Macos]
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
        #[cfg(not(any(windows, target_os = "macos")))]
        Err(LiveError::Failed(
            "modules are only listed on Windows and macOS".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
