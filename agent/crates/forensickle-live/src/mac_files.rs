//! Three things a Mac knows of its files and of who is watching, asked
//! of the running system.
//!
//! `volume_snapshots`: the snapshots each mounted APFS volume holds, by
//! the system's own `diskutil`. A snapshot is the volume as it was at a
//! moment: Time Machine makes them hourly, an update makes one of the
//! system before it changes it, and a file deleted since is still in
//! one.
//!   volume              where the volume is mounted
//!   name, snapshot_uuid, transaction
//!   kind                `time_machine`, `system_update` or `other`, by
//!                       the name
//!   named_time          the time in a Time Machine snapshot's name, as
//!                       `2024-03-01 09:30:00`
//!   purgeable           whether the system may remove it for room
//!   limits_shrinking    whether it is what keeps the container from
//!                       being made smaller
//!
//! `file_origins`: the files that carry a note of where they came from.
//! A program that downloads a file marks it as quarantined, and most
//! write the addresses it came from beside it; both stay with the file
//! wherever it is moved on the Mac. Looked for in each person's
//! Downloads, Desktop and Documents, four folders deep, and among the
//! applications.
//!   path, name, username, size, created, modified
//!   where_from          the addresses: commonly the file's own and the
//!                       page it was linked from
//!   quarantine          the mark as written
//!   quarantine_flags, quarantine_time (UTC epoch ms),
//!   quarantine_agent    the program that downloaded it
//!   quarantine_id       the event's identifier, which `quarantine_events`
//!                       has more of
//!   attributes          the names of all the file's extended attributes
//!
//! `event_taps`: the programs listening to the keyboard and the mouse.
//! An event tap sees, and may change, what is typed and clicked before
//! the program it was meant for does. Accessibility tools and window
//! managers use them, and so does a keylogger.
//!   tap_id, enabled
//!   tap_point           `hid` (as it comes from the device), `session`
//!                       or `annotated_session`
//!   listen_only         whether it only watches, or may change events
//!   events_mask         the kinds of event it asked for, as a number
//!   events              the same by name
//!   keyboard            whether keys are among them
//!   tapping_pid, tapping_process
//!                       the program listening, with its path
//!   tapped_pid          the one program it listens to, or 0 for all

// Off a Mac only the tests use what reads the answers.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const SNAPSHOT_FIELDS: [&str; 9] = [
    "volume",
    "name",
    "snapshot_uuid",
    "transaction",
    "kind",
    "named_time",
    "purgeable",
    "limits_shrinking",
    "error",
];

const ORIGIN_FIELDS: [&str; 14] = [
    "path",
    "name",
    "username",
    "size",
    "created",
    "modified",
    "where_from",
    "quarantine",
    "quarantine_flags",
    "quarantine_time",
    "quarantine_agent",
    "quarantine_id",
    "attributes",
    "error",
];

const TAP_FIELDS: [&str; 11] = [
    "tap_id",
    "enabled",
    "tap_point",
    "listen_only",
    "events_mask",
    "events",
    "keyboard",
    "tapping_pid",
    "tapping_process",
    "tapped_pid",
    "error",
];

fn blank(fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

/// `com.apple.TimeMachine.2024-03-01-093000.local` gives its kind and
/// the time in it.
fn named(name: &str) -> (&'static str, Option<String>) {
    if let Some(rest) = name.strip_prefix("com.apple.TimeMachine.") {
        let stamp = rest.split('.').next().unwrap_or_default();
        let digits = stamp.bytes().filter(u8::is_ascii_digit).count();
        let time = (stamp.len() == 17 && digits == 14).then(|| {
            format!(
                "{} {}:{}:{}",
                &stamp[..10],
                &stamp[11..13],
                &stamp[13..15],
                &stamp[15..17]
            )
        });
        return ("time_machine", time);
    }
    if name.starts_with("com.apple.os.update-") || name.starts_with("com.apple.bless.") {
        return ("system_update", None);
    }
    ("other", None)
}

/// The entries for what `diskutil apfs listSnapshots -plist` said of a
/// volume.
fn snapshots_of(volume: &str, answer: &[u8], entries: &mut Vec<Value>) {
    let listed = match forensickle_parsers::plist_json(answer) {
        Ok(listed) => listed,
        Err(why) => {
            let mut entry = blank(&SNAPSHOT_FIELDS);
            entry.insert("volume".into(), json!(volume));
            entry.insert(
                "error".into(),
                json!(format!("the list of snapshots could not be read: {why}")),
            );
            entries.push(Value::Object(entry));
            return;
        }
    };
    for snapshot in listed["Snapshots"].as_array().into_iter().flatten() {
        let mut entry = blank(&SNAPSHOT_FIELDS);
        let name = snapshot["SnapshotName"].as_str().unwrap_or_default();
        let (kind, time) = named(name);
        entry.insert("volume".into(), json!(volume));
        entry.insert("name".into(), json!(name));
        entry.insert("snapshot_uuid".into(), snapshot["SnapshotUUID"].clone());
        entry.insert("transaction".into(), snapshot["SnapshotXID"].clone());
        entry.insert("kind".into(), json!(kind));
        entry.insert("named_time".into(), json!(time));
        entry.insert("purgeable".into(), snapshot["Purgeable"].clone());
        entry.insert(
            "limits_shrinking".into(),
            snapshot["LimitingContainerShrink"].clone(),
        );
        entries.push(Value::Object(entry));
    }
}

/// What a quarantine mark says: `0083;65e1f2a8;Safari;<identifier>`.
fn quarantine(mark: &str, entry: &mut Map<String, Value>) {
    let mut parts = mark.trim_end_matches('\0').split(';');
    entry.insert("quarantine".into(), json!(mark.trim_end_matches('\0')));
    entry.insert("quarantine_flags".into(), json!(parts.next()));
    let time = parts
        .next()
        .and_then(|hex| i64::from_str_radix(hex, 16).ok());
    entry.insert(
        "quarantine_time".into(),
        json!(time.map(|seconds| seconds * 1000)),
    );
    entry.insert(
        "quarantine_agent".into(),
        json!(parts.next().filter(|agent| !agent.is_empty())),
    );
    entry.insert(
        "quarantine_id".into(),
        json!(parts.next().filter(|id| !id.is_empty())),
    );
}

/// The kinds of event a mask asks for, by name.
fn events(mask: u64) -> Vec<&'static str> {
    const NAMES: [(u32, &str); 16] = [
        (1, "left_mouse_down"),
        (2, "left_mouse_up"),
        (3, "right_mouse_down"),
        (4, "right_mouse_up"),
        (5, "mouse_moved"),
        (6, "left_mouse_dragged"),
        (7, "right_mouse_dragged"),
        (10, "key_down"),
        (11, "key_up"),
        (12, "flags_changed"),
        (14, "system_defined"),
        (22, "scroll_wheel"),
        (23, "tablet_pointer"),
        (25, "other_mouse_down"),
        (26, "other_mouse_up"),
        (27, "other_mouse_dragged"),
    ];
    NAMES
        .iter()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

pub struct VolumeSnapshots;

impl LiveCollector for VolumeSnapshots {
    fn artifact_id(&self) -> &'static str {
        "volume_snapshots"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SNAPSHOT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::snapshots()
    }
}

pub struct FileOrigins;

impl LiveCollector for FileOrigins {
    fn artifact_id(&self) -> &'static str {
        "file_origins"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ORIGIN_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(native::origins())
    }
}

pub struct EventTaps;

impl LiveCollector for EventTaps {
    fn artifact_id(&self) -> &'static str {
        "event_taps"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TAP_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(native::taps())
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn snapshots() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }

    pub fn origins() -> Vec<Value> {
        Vec::new()
    }

    pub fn taps() -> Vec<Value> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use super::*;

    /// How deep under a person's folder a file is looked for.
    const DEPTH: usize = 4;
    /// The most files looked at for one person.
    const MOST: usize = 100_000;

    pub fn snapshots() -> Result<Vec<Value>, LiveError> {
        let mut volumes = vec!["/".to_string(), "/System/Volumes/Data".to_string()];
        if let Ok(listing) = std::fs::read_dir("/Volumes") {
            let mut more: Vec<String> = listing
                .flatten()
                // The boot volume is listed there by a link to `/`.
                .filter(|item| item.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|item| item.path().to_string_lossy().into_owned())
                .collect();
            more.sort();
            volumes.extend(more);
        }
        let mut entries = Vec::new();
        for volume in volumes {
            let command = format!("diskutil apfs listSnapshots -plist {volume}");
            let answer = std::process::Command::new("/usr/sbin/diskutil")
                .args(["apfs", "listSnapshots", "-plist", &volume])
                .output()
                .map_err(|source| LiveError::Command { command, source })?;
            // A volume that is not APFS is refused, and has none.
            if answer.status.success() {
                snapshots_of(&volume, &answer.stdout, &mut entries);
            }
        }
        Ok(entries)
    }

    fn c_path(path: &Path) -> Option<CString> {
        CString::new(path.as_os_str().as_bytes()).ok()
    }

    /// The names of a file's extended attributes. Links are not followed.
    fn names(path: &CString) -> Vec<String> {
        // SAFETY: the path is a C string; a null buffer asks for the size.
        let size = unsafe {
            libc::listxattr(path.as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW)
        };
        if size <= 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: the buffer is as long as is said.
        let filled = unsafe {
            libc::listxattr(
                path.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::XATTR_NOFOLLOW,
            )
        };
        if filled <= 0 {
            return Vec::new();
        }
        buffer.truncate(filled as usize);
        buffer
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect()
    }

    /// What one of a file's extended attributes holds.
    fn value(path: &CString, name: &str) -> Option<Vec<u8>> {
        let name = CString::new(name).ok()?;
        // SAFETY: both are C strings; a null buffer asks for the size.
        let size = unsafe {
            libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if size < 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: the buffer is as long as is said.
        let filled = unsafe {
            libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        (filled >= 0).then(|| {
            buffer.truncate(filled as usize);
            buffer
        })
    }

    fn milliseconds(time: std::io::Result<std::time::SystemTime>) -> Option<i64> {
        let since = time.ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
        i64::try_from(since.as_millis()).ok()
    }

    /// An entry for a file, if it says where it came from.
    pub(super) fn origin(path: &Path, username: Option<&str>) -> Option<Value> {
        let c = c_path(path)?;
        let attributes = names(&c);
        let from = attributes
            .iter()
            .any(|name| name == "com.apple.metadata:kMDItemWhereFroms");
        let marked = attributes.iter().any(|name| name == "com.apple.quarantine");
        if !from && !marked {
            return None;
        }
        let mut entry = blank(&ORIGIN_FIELDS);
        entry.insert("path".into(), json!(path.to_string_lossy()));
        entry.insert(
            "name".into(),
            json!(path.file_name().map(|name| name.to_string_lossy())),
        );
        entry.insert("username".into(), json!(username));
        if let Ok(found) = path.symlink_metadata() {
            entry.insert("size".into(), json!(found.is_file().then(|| found.len())));
            entry.insert("created".into(), json!(milliseconds(found.created())));
            entry.insert("modified".into(), json!(milliseconds(found.modified())));
        }
        if from {
            match value(&c, "com.apple.metadata:kMDItemWhereFroms")
                .map(|bytes| forensickle_parsers::plist_json(&bytes))
            {
                Some(Ok(list)) => {
                    entry.insert(
                        "where_from".into(),
                        if list.is_array() { list } else { json!([list]) },
                    );
                }
                Some(Err(why)) => {
                    entry.insert(
                        "error".into(),
                        json!(format!("where it came from could not be read: {why}")),
                    );
                }
                None => {}
            }
        }
        if let Some(mark) = value(&c, "com.apple.quarantine").filter(|_| marked) {
            quarantine(&String::from_utf8_lossy(&mark), &mut entry);
        }
        entry.insert("attributes".into(), json!(attributes));
        Some(Value::Object(entry))
    }

    /// Looks through a folder and those in it. An application is one
    /// thing and is not looked into.
    pub(super) fn walk(
        folder: &Path,
        username: Option<&str>,
        depth: usize,
        seen: &mut usize,
        entries: &mut Vec<Value>,
    ) {
        let Ok(listing) = std::fs::read_dir(folder) else {
            return;
        };
        let mut items: Vec<PathBuf> = listing.flatten().map(|item| item.path()).collect();
        items.sort();
        for path in items {
            if *seen >= MOST {
                return;
            }
            *seen += 1;
            entries.extend(origin(&path, username));
            let bundle = path.extension().is_some_and(|ending| ending == "app");
            let folder = path.symlink_metadata().is_ok_and(|found| found.is_dir());
            if folder && !bundle && depth > 1 {
                walk(&path, username, depth - 1, seen, entries);
            }
        }
    }

    pub fn origins() -> Vec<Value> {
        let mut entries = Vec::new();
        let mut homes: Vec<PathBuf> = std::fs::read_dir("/Users")
            .map(|listing| {
                listing
                    .flatten()
                    .map(|item| item.path())
                    .filter(|path| path.is_dir())
                    .collect()
            })
            .unwrap_or_default();
        homes.sort();
        for home in homes {
            let name = home
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            if name.as_deref() == Some("Shared") {
                continue;
            }
            let mut seen = 0;
            for folder in ["Downloads", "Desktop", "Documents"] {
                walk(
                    &home.join(folder),
                    name.as_deref(),
                    DEPTH,
                    &mut seen,
                    &mut entries,
                );
            }
            walk(
                &home.join("Applications"),
                name.as_deref(),
                1,
                &mut seen,
                &mut entries,
            );
        }
        let mut seen = 0;
        walk(Path::new("/Applications"), None, 2, &mut seen, &mut entries);
        entries
    }

    /// What the system says of one event tap: `CGEventTapInformation`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Tap {
        id: u32,
        point: u32,
        options: u32,
        events: u64,
        tapping: libc::pid_t,
        tapped: libc::pid_t,
        enabled: bool,
        least: f32,
        average: f32,
        most: f32,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGGetEventTapList(most: u32, taps: *mut Tap, count: *mut u32) -> i32;
    }

    fn program(pid: libc::pid_t) -> Option<String> {
        let mut buffer = vec![0u8; 4096];
        // SAFETY: the buffer is as long as is said.
        let length =
            unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        (length > 0).then(|| String::from_utf8_lossy(&buffer[..length as usize]).into_owned())
    }

    pub fn taps() -> Vec<Value> {
        let mut count = 0u32;
        // SAFETY: with no room given, only the count is written.
        let refused = unsafe { CGGetEventTapList(0, std::ptr::null_mut(), &mut count) };
        let mut taps = vec![Tap::default(); count as usize];
        // SAFETY: the list has room for as many as is said.
        let refused = if refused == 0 && count > 0 {
            unsafe { CGGetEventTapList(count, taps.as_mut_ptr(), &mut count) }
        } else {
            refused
        };
        if refused != 0 {
            let mut entry = blank(&TAP_FIELDS);
            entry.insert(
                "error".into(),
                json!(format!(
                    "the system would not list the event taps: error {refused}"
                )),
            );
            return vec![Value::Object(entry)];
        }
        taps.truncate(count as usize);
        taps.iter()
            .map(|tap| {
                let mut entry = blank(&TAP_FIELDS);
                let names = events(tap.events);
                entry.insert("tap_id".into(), json!(tap.id));
                entry.insert("enabled".into(), json!(tap.enabled));
                let point = match tap.point {
                    0 => Some("hid"),
                    1 => Some("session"),
                    2 => Some("annotated_session"),
                    _ => None,
                };
                entry.insert("tap_point".into(), json!(point));
                entry.insert("listen_only".into(), json!(tap.options == 1));
                entry.insert("events_mask".into(), json!(tap.events));
                entry.insert(
                    "keyboard".into(),
                    json!(names.iter().any(|name| name.starts_with("key_"))),
                );
                entry.insert("events".into(), json!(names));
                entry.insert("tapping_pid".into(), json!(tap.tapping));
                entry.insert("tapping_process".into(), json!(program(tap.tapping)));
                entry.insert("tapped_pid".into(), json!(tap.tapped));
                Value::Object(entry)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volumes_snapshots_are_entries_by_kind() {
        let answer = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Snapshots</key><array>
<dict><key>LimitingContainerShrink</key><false/><key>Purgeable</key><true/>
<key>SnapshotName</key><string>com.apple.TimeMachine.2024-03-01-093000.local</string>
<key>SnapshotUUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>SnapshotXID</key><integer>4242</integer></dict>
<dict><key>Purgeable</key><false/>
<key>SnapshotName</key><string>com.apple.os.update-ABCDEF</string>
<key>SnapshotUUID</key><string>66666666-2222-3333-4444-555555555555</string>
<key>SnapshotXID</key><integer>17</integer></dict>
</array></dict></plist>"#;
        let mut entries = Vec::new();
        snapshots_of("/System/Volumes/Data", answer, &mut entries);
        snapshots_of("/Volumes/KEY", b"nothing of the kind", &mut entries);
        forensickle_parsers::assert_declared_fields(
            "volume_snapshots",
            VolumeSnapshots.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(
            (&first["kind"], &first["named_time"]),
            (&json!("time_machine"), &json!("2024-03-01 09:30:00"))
        );
        assert_eq!(
            (
                &first["transaction"],
                &first["purgeable"],
                &first["limits_shrinking"]
            ),
            (&json!(4242), &json!(true), &json!(false))
        );
        assert_eq!(
            (&entries[1]["kind"], &entries[1]["named_time"]),
            (&json!("system_update"), &Value::Null)
        );
        assert!(entries[2]["error"].is_string() && entries[2]["volume"] == json!("/Volumes/KEY"));
    }

    #[test]
    fn a_quarantine_mark_and_an_event_mask_are_read() {
        let mut entry = blank(&ORIGIN_FIELDS);
        quarantine(
            "0083;65e1f2a8;Safari;11111111-2222-3333-4444-555555555555",
            &mut entry,
        );
        assert_eq!(
            (&entry["quarantine_flags"], &entry["quarantine_agent"]),
            (&json!("0083"), &json!("Safari"))
        );
        assert_eq!(entry["quarantine_time"], json!(0x65e1_f2a8_i64 * 1000));
        assert_eq!(
            entry["quarantine_id"],
            json!("11111111-2222-3333-4444-555555555555")
        );
        quarantine("0181;65e1f2a8;;", &mut entry);
        assert_eq!(
            (&entry["quarantine_agent"], &entry["quarantine_id"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(
            events((1 << 10) | (1 << 11) | (1 << 5)),
            vec!["mouse_moved", "key_down", "key_up"]
        );
        assert!(events(0).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_file_that_says_where_it_came_from_is_an_entry() {
        use std::os::unix::ffi::OsStrExt;
        let folder = std::env::temp_dir().join(format!("fs-origins-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("inner")).unwrap();
        std::fs::write(folder.join("plain.txt"), b"x").unwrap();
        let file = folder.join("inner/tool.dmg");
        std::fs::write(&file, b"12345").unwrap();
        let path = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        let set = |name: &str, value: &[u8]| {
            let name = std::ffi::CString::new(name).unwrap();
            // SAFETY: both are C strings and the value is as long as is said.
            let done = unsafe {
                libc::setxattr(
                    path.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                    0,
                )
            };
            assert_eq!(done, 0);
        };
        set("com.apple.quarantine", b"0083;65e1f2a8;Safari;ABC");
        set(
            "com.apple.metadata:kMDItemWhereFroms",
            br#"<plist version="1.0"><array><string>https://example.com/tool.dmg</string><string>https://example.com/</string></array></plist>"#,
        );
        let mut entries = Vec::new();
        let mut seen = 0;
        native::walk(&folder, Some("ada"), 4, &mut seen, &mut entries);
        let mut shallow = Vec::new();
        native::walk(&folder, Some("ada"), 1, &mut 0, &mut shallow);
        std::fs::remove_dir_all(&folder).unwrap();
        forensickle_parsers::assert_declared_fields("file_origins", FileOrigins.fields(), &entries);
        assert_eq!((entries.len(), seen, shallow.len()), (1, 3, 0));
        let entry = &entries[0];
        assert_eq!(
            (&entry["name"], &entry["size"], &entry["username"]),
            (&json!("tool.dmg"), &json!(5), &json!("ada"))
        );
        assert_eq!(
            entry["where_from"],
            json!(["https://example.com/tool.dmg", "https://example.com/"])
        );
        assert_eq!(
            (&entry["quarantine_agent"], &entry["quarantine_id"]),
            (&json!("Safari"), &json!("ABC"))
        );
        assert!(entry["attributes"].as_array().unwrap().len() >= 2);
    }

    /// What this machine has: counts only.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn real() {
        for (name, entries) in [
            ("volume_snapshots", VolumeSnapshots.collect().unwrap()),
            ("file_origins", FileOrigins.collect().unwrap()),
            ("event_taps", EventTaps.collect().unwrap()),
        ] {
            let filled: Vec<String> = entries
                .first()
                .and_then(Value::as_object)
                .map(|first| {
                    first
                        .keys()
                        .map(|key| {
                            format!(
                                "{key} {}",
                                entries.iter().filter(|e| !e[key].is_null()).count()
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            println!("{name}: {} entries: {}", entries.len(), filled.join(", "));
            for entry in entries.iter().filter(|_| name == "event_taps") {
                let program = entry["tapping_process"]
                    .as_str()
                    .and_then(|path| path.rsplit('/').next());
                println!(
                    "  {program:?} point {} listen_only {} keyboard {} tapped {}",
                    entry["tap_point"],
                    entry["listen_only"],
                    entry["keyboard"],
                    entry["tapped_pid"]
                );
            }
        }
    }
}
