//! Every handle every process has open at the moment of collection.
//!
//! A handle is a process's hold on something: a file, a registry key, a
//! named pipe, a mutex, another process. What a process has open says what
//! it is doing that its name does not: which files and keys it is working
//! on, the mutex a malware family is known by, the pipe it talks through,
//! and which processes hold a way into another (into the login process,
//! for one).
//!
//! Entry fields:
//!   pid, process_name, process_path   the process that holds the handle
//!   handle             its number in that process
//!   type               the kind of object: File, Key, Mutant, Section,
//!                      Event, Process, Thread, Token, ...
//!   name               the object's name as the kernel has it, where it
//!                      has one: `\Device\HarddiskVolume3\Users\...`,
//!                      `\REGISTRY\MACHINE\...`, `\Sessions\1\BaseNamedObjects\...`
//!   path               for a file on a drive, the name as a drive path
//!   target_pid, target_process   for a handle to a process or a thread,
//!                      the process it is to
//!   target_tid         for a handle to a thread, the thread
//!   access             the rights the handle carries, as Windows' number
//!                      for them in hexadecimal
//!   inherit, protect_from_close   two things set on the handle itself
//!   object             the kernel's address for the object: two handles
//!                      with the same address are to the same thing
//!   note               why a handle has no name, where the reason is
//!                      known
//!
//! The collector's own handles are left out. A process Windows protects
//! does not let its handles be looked at: they are listed with their type
//! and no name.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct Handles;

const FIELDS: [&str; 15] = [
    "pid",
    "process_name",
    "process_path",
    "handle",
    "type",
    "name",
    "path",
    "target_pid",
    "target_process",
    "target_tid",
    "access",
    "inherit",
    "protect_from_close",
    "object",
    "note",
];

/// A handle as it was found.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub pid: u32,
    pub handle: u64,
    pub object: u64,
    pub access: u32,
    pub attributes: u32,
    /// Windows' number for the kind of object.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub kind_index: u16,
    pub kind: Option<String>,
    pub name: Option<String>,
    pub target_pid: Option<u32>,
    pub target_tid: Option<u32>,
    pub note: Option<&'static str>,
}

impl LiveCollector for Handles {
    fn artifact_id(&self) -> &'static str {
        "handles"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        self.collect_each(&mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    /// The handles are held as they were found, which is small, and each
    /// is made into an entry only as it is handed over: the entries of a
    /// few hundred thousand handles, held at once, are hundreds of
    /// megabytes.
    #[cfg_attr(not(windows), allow(unused_variables))]
    fn collect_each(
        &self,
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        #[cfg(windows)]
        {
            let found = crate::win_handles::handles()
                .map_err(|e| LiveError::Failed(format!("cannot list handles: {e}")))?;
            let processes: HashMap<u32, (String, Option<String>)> = crate::processes::summaries()
                .into_iter()
                .map(|(pid, process)| (pid, (process.name, process.path)))
                .collect();
            let volumes: Vec<(String, String)> = crate::volumes()
                .unwrap_or_default()
                .into_iter()
                .map(|volume| (volume.device, volume.letter))
                .collect();
            each_entry(&found, &processes, &volumes, sink)
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "handles are only listed on Windows".into(),
        ))
    }
}

/// `\Device\HarddiskVolume3\Users\x` as `C:\Users\x`, given which device
/// each drive is.
fn drive_path(name: &str, volumes: &[(String, String)]) -> Option<String> {
    volumes.iter().find_map(|(device, letter)| {
        let rest = name.get(device.len()..)?;
        (name[..device.len()].eq_ignore_ascii_case(device)
            && (rest.is_empty() || rest.starts_with('\\')))
        .then(|| format!("{letter}{}", if rest.is_empty() { "\\" } else { rest }))
    })
}

/// Every handle as an entry, all at once.
#[cfg(test)]
fn entries(
    found: &[Found],
    processes: &HashMap<u32, (String, Option<String>)>,
    volumes: &[(String, String)],
) -> Vec<Value> {
    let mut entries = Vec::new();
    each_entry(found, processes, volumes, &mut |entry| {
        entries.push(entry);
        Ok(())
    })
    .expect("nothing refuses an entry here");
    entries
}

/// Gives each handle to `sink` as an entry, by process and then by number.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn each_entry(
    found: &[Found],
    processes: &HashMap<u32, (String, Option<String>)>,
    volumes: &[(String, String)],
    sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
) -> Result<(), LiveError> {
    let mut found: Vec<&Found> = found.iter().collect();
    found.sort_by_key(|handle| (handle.pid, handle.handle));
    for handle in found {
        let entry = {
            let process = processes.get(&handle.pid);
            let is_file = handle.kind.as_deref() == Some("File");
            json!({
                "pid": handle.pid,
                "process_name": process.map(|(name, _)| name),
                "process_path": process.and_then(|(_, path)| path.as_ref()),
                "handle": handle.handle,
                "type": handle.kind,
                "name": handle.name,
                "path": handle
                    .name
                    .as_deref()
                    .filter(|_| is_file)
                    .and_then(|name| drive_path(name, volumes)),
                "target_pid": handle.target_pid,
                "target_process": handle
                    .target_pid
                    .and_then(|pid| processes.get(&pid))
                    .map(|(name, _)| name),
                "target_tid": handle.target_tid,
                "access": format!("0x{:08x}", handle.access),
                "inherit": handle.attributes & 0x2 != 0,
                "protect_from_close": handle.attributes & 0x1 != 0,
                "object": (handle.object != 0).then(|| format!("0x{:016x}", handle.object)),
                "note": handle.note,
            })
        };
        sink(entry)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_handle_is_an_entry_with_its_process_and_what_it_is_to() {
        let found = [
            Found {
                pid: 800,
                handle: 0x1c4,
                object: 0xffff_8000_1234_5678,
                access: 0x1fffff,
                attributes: 0,
                kind: Some("Process".into()),
                target_pid: Some(700),
                ..Found::default()
            },
            Found {
                pid: 800,
                handle: 0x40,
                access: 0x12019f,
                attributes: 0x2,
                kind: Some("File".into()),
                name: Some(r"\Device\HarddiskVolume3\Users\ada\notes.txt".into()),
                ..Found::default()
            },
            Found {
                pid: 4,
                handle: 0x8,
                kind: Some("Key".into()),
                name: Some(r"\REGISTRY\MACHINE\SYSTEM".into()),
                attributes: 0x1,
                ..Found::default()
            },
            Found {
                pid: 900,
                handle: 0x10,
                kind: Some("File".into()),
                note: Some("the process does not allow its handles to be looked at"),
                ..Found::default()
            },
        ];
        let processes = HashMap::from([
            (
                800,
                (
                    "tool.exe".to_string(),
                    Some(r"C:\Tools\tool.exe".to_string()),
                ),
            ),
            (700, ("lsass.exe".to_string(), None)),
            (4, ("System".to_string(), None)),
        ]);
        let volumes = [
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume30".to_string(), "E:".to_string()),
        ];
        let entries = entries(&found, &processes, &volumes);
        forensickle_parsers::assert_declared_fields("handles", &FIELDS, &entries);
        // By process, then by handle.
        assert_eq!(entries[0]["pid"], 4);
        assert_eq!(entries[0]["type"], "Key");
        assert_eq!(entries[0]["name"], r"\REGISTRY\MACHINE\SYSTEM");
        assert_eq!(entries[0]["path"], Value::Null);
        assert_eq!(entries[0]["protect_from_close"], true);
        assert_eq!(entries[0]["object"], Value::Null);

        let file = &entries[1];
        assert_eq!(file["handle"], 0x40);
        assert_eq!(file["process_name"], "tool.exe");
        assert_eq!(file["process_path"], r"C:\Tools\tool.exe");
        assert_eq!(file["path"], r"C:\Users\ada\notes.txt");
        assert_eq!(file["access"], "0x0012019f");
        assert_eq!(file["inherit"], true);

        let process = &entries[2];
        assert_eq!(process["type"], "Process");
        assert_eq!(process["target_pid"], 700);
        assert_eq!(process["target_process"], "lsass.exe");
        assert_eq!(process["object"], "0xffff800012345678");

        assert_eq!(entries[3]["process_name"], Value::Null);
        assert_eq!(
            entries[3]["note"],
            "the process does not allow its handles to be looked at"
        );
    }

    #[test]
    fn a_device_is_only_the_drive_it_is() {
        let volumes = [
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume30".to_string(), "E:".to_string()),
        ];
        assert_eq!(
            drive_path(r"\Device\HarddiskVolume30\x.txt", &volumes).as_deref(),
            Some(r"E:\x.txt")
        );
        assert_eq!(
            drive_path(r"\device\harddiskvolume3", &volumes).as_deref(),
            Some(r"C:\")
        );
        assert_eq!(drive_path(r"\Device\NamedPipe\x", &volumes), None);
        assert_eq!(drive_path(r"\Device\Mup\server\share\x", &volumes), None);
    }

    /// This process holds a handle to a file it has just opened, and one
    /// to itself.
    #[cfg(windows)]
    #[test]
    fn the_live_table_names_a_file_another_process_has_open() {
        if forensickle_core::privilege::is_elevated() != Some(true) {
            eprintln!("not elevated: other processes cannot be looked into, skipping");
            return;
        }
        let entries = Handles.collect().unwrap();
        forensickle_parsers::assert_declared_fields("handles", &FIELDS, &entries);
        assert!(entries.len() > 1000, "only {} handles", entries.len());
        // Some process has its own program or a system library open.
        assert!(entries
            .iter()
            .any(|e| e["type"] == "File" && e["path"].as_str().is_some_and(|p| p.contains(":\\"))));
        assert!(entries.iter().any(|e| e["type"] == "Key"
            && e["name"]
                .as_str()
                .is_some_and(|n| n.starts_with(r"\REGISTRY\"))));
        assert!(entries
            .iter()
            .any(|e| e["type"] == "Process" && e["target_pid"].is_u64()));
    }
}
