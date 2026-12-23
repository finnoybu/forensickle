//! Every file and folder on the machine's own volumes, with a hash of
//! every program among them.
//!
//! `file_listing`: one entry for each file, folder, link and other
//! thing under the system's and the data's volumes, as the file system
//! has them now: where it is, what it is, how big, its four times, who
//! owns it, its permissions and flags, and for a link what it leads to.
//! A file that is a program by its first bytes (Mach-O, ELF, or a
//! Windows program) is hashed, so that any program on the machine can be
//! looked up by its hash, whether or not it has run. Other volumes, the
//! system's pseudo file systems and the volumes of snapshots and
//! virtual memory are left alone, and on macOS a folder reached twice
//! through a firmlink is listed once, by the path people use.
//!
//! It is a listing of millions of entries, so it is written as it is
//! made, and stops at a ceiling with a note. It is for the full profile.
//!
//! Entry fields:
//!   path, name
//!   kind                 `file`, `folder`, `link`, `socket`, `pipe`,
//!                        `device` or `other`
//!   size                 in bytes; a folder's is its entry's
//!   created, modified, accessed, changed
//!                        UTC epoch ms; `changed` is when the record
//!                        last changed, which no ordinary program sets
//!   owner_id, owner, group_id, group
//!   mode                 the permissions, in octal, with the set-user,
//!                        set-group and sticky bits
//!   inode
//!   link_target          what a link leads to, as written in it
//!   flags                the file system's flags as words: `hidden`,
//!                        `immutable`, `append_only`, `compressed`,
//!                        `restricted` (the system's own, on macOS),
//!                        `no_dump`; and `dot` for a name that begins
//!                        with one
//!   program              true if the file begins as a program does
//!   md5, sha1, sha256    of a program; empty for anything else, and
//!                        for a program larger than the ceiling
//!   error                a folder that could not be listed, or a
//!                        program that could not be read

#![cfg_attr(windows, allow(dead_code, unused_imports))]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "kind",
    "size",
    "created",
    "modified",
    "accessed",
    "changed",
    "owner_id",
    "owner",
    "group_id",
    "group",
    "mode",
    "inode",
    "link_target",
    "flags",
    "program",
    "md5",
    "sha1",
    "sha256",
    "error",
];

/// How many entries are made before the listing stops and says so.
pub const MOST: usize = 10_000_000;

/// A program larger than this is said to be one and not hashed.
const HASH_LIMIT: u64 = 512 * 1024 * 1024;

/// Folders no listing goes into: the system's view of itself, other
/// volumes, and the volumes of the system's own housekeeping.
#[cfg(target_os = "macos")]
const SKIPPED: &[&str] = &[
    "/dev",
    "/Volumes",
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/Hardware",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Recovery",
    "/private/var/vm",
    "/.vol",
];
#[cfg(not(target_os = "macos"))]
const SKIPPED: &[&str] = &["/dev", "/proc", "/sys", "/run", "/tmp/.X11-unix"];

/// Where the walk goes and where it stops.
pub struct Scope {
    pub roots: Vec<PathBuf>,
    /// Folders not gone into, by their whole path.
    pub skipped: Vec<PathBuf>,
    /// The devices that are the machine's own; a folder on another is
    /// not gone into. `None` goes everywhere the roots lead.
    pub devices: Option<HashSet<u64>>,
    /// The most entries to make.
    pub most: usize,
}

impl Scope {
    /// The machine's own volumes: the root and, on macOS, the data
    /// volume, which the root reaches through firmlinks. A folder of the
    /// data volume that a firmlink leads to is listed through the
    /// firmlink, by its ordinary path, and not again under the data
    /// volume's own mount.
    #[cfg(not(windows))]
    pub fn machine() -> Scope {
        use std::os::unix::fs::MetadataExt;
        let mut devices = HashSet::new();
        let mut skipped: Vec<PathBuf> = SKIPPED.iter().map(PathBuf::from).collect();
        let places: &[&str] = if cfg!(target_os = "macos") {
            &["/", "/System/Volumes/Data"]
        } else {
            &["/", "/home", "/boot", "/var", "/usr", "/opt", "/srv"]
        };
        for place in places {
            if let Ok(about) = std::fs::metadata(place) {
                devices.insert(about.dev());
            }
        }
        if cfg!(target_os = "macos") {
            if let Ok(text) = std::fs::read_to_string("/usr/share/firmlinks") {
                for line in text.lines() {
                    if let Some((_, target)) = line.split_once('\t') {
                        skipped.push(Path::new("/System/Volumes/Data").join(target.trim()));
                    }
                }
            }
        }
        Scope {
            roots: vec![PathBuf::from("/")],
            skipped,
            devices: Some(devices),
            most: MOST,
        }
    }
}

fn epoch_ms(seconds: i64, nanoseconds: i64) -> i64 {
    seconds * 1000 + nanoseconds / 1_000_000
}

/// The words for a file's flags, from the number the file system keeps
/// (macOS and the BSDs) and the name.
fn flag_words(flags: u32, name: &str) -> Vec<&'static str> {
    let mut words = Vec::new();
    if flags & 0x0000_8000 != 0 {
        words.push("hidden");
    }
    if flags & (0x0000_0002 | 0x0002_0000) != 0 {
        words.push("immutable");
    }
    if flags & (0x0000_0004 | 0x0004_0000) != 0 {
        words.push("append_only");
    }
    if flags & 0x0000_0020 != 0 {
        words.push("compressed");
    }
    if flags & 0x0008_0000 != 0 {
        words.push("restricted");
    }
    if flags & 0x0000_0001 != 0 {
        words.push("no_dump");
    }
    if name.starts_with('.') {
        words.push("dot");
    }
    words
}

/// Whether a file's first bytes are a program's: Mach-O, fat Mach-O,
/// ELF, or a Windows program.
fn is_program(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    matches!(
        head[..4],
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0x7f, b'E', b'L', b'F']
    ) || (head[0] == b'M' && head[1] == b'Z')
}

/// Whether a file is worth opening to see if it is a program: it may be
/// run, or is named as a library or a Windows program is. A library
/// with its version after the name (`libssl.so.3`) is one too: Linux
/// keeps most libraries so, and without leave to run them.
fn may_be_program(path: &Path, mode: u32) -> bool {
    if mode & 0o111 != 0 {
        return true;
    }
    let versioned_library = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.split_once(".so."))
        .is_some_and(|(_, version)| {
            version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
        });
    if versioned_library {
        return true;
    }
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    matches!(
        extension.as_deref(),
        Some("dylib" | "so" | "exe" | "dll" | "sys" | "scr" | "com" | "bundle" | "o")
    )
}

#[cfg(not(windows))]
fn names_of(uid: u32, gid: u32) -> (Option<String>, Option<String>) {
    (crate::processes::name_of_user(uid), name_of_group(gid))
}

#[cfg(not(windows))]
fn name_of_group(gid: u32) -> Option<String> {
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0u8; 4096];
    let mut found: *mut libc::group = std::ptr::null_mut();
    let code = unsafe {
        libc::getgrgid_r(
            gid,
            &mut group,
            buffer.as_mut_ptr() as *mut libc::c_char,
            buffer.len(),
            &mut found,
        )
    };
    if code != 0 || found.is_null() || group.gr_name.is_null() {
        return None;
    }
    Some(
        unsafe { std::ffi::CStr::from_ptr(group.gr_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

#[cfg(windows)]
fn name_of_group(_gid: u32) -> Option<String> {
    None
}

/// One thing in a folder, as an entry.
#[cfg(not(windows))]
fn describe(path: &Path, about: &std::fs::Metadata) -> Map<String, Value> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    entry.insert("path".into(), json!(path.display().to_string()));
    entry.insert("name".into(), json!(name));
    let kind = about.file_type();
    let word = if kind.is_symlink() {
        "link"
    } else if kind.is_dir() {
        "folder"
    } else if kind.is_file() {
        "file"
    } else if kind.is_socket() {
        "socket"
    } else if kind.is_fifo() {
        "pipe"
    } else if kind.is_block_device() || kind.is_char_device() {
        "device"
    } else {
        "other"
    };
    entry.insert("kind".into(), json!(word));
    entry.insert("size".into(), json!(about.len()));
    entry.insert(
        "modified".into(),
        json!(epoch_ms(about.mtime(), about.mtime_nsec())),
    );
    entry.insert(
        "accessed".into(),
        json!(epoch_ms(about.atime(), about.atime_nsec())),
    );
    entry.insert(
        "changed".into(),
        json!(epoch_ms(about.ctime(), about.ctime_nsec())),
    );
    entry.insert(
        "created".into(),
        json!(about
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)),
    );
    let (owner, group) = names_of(about.uid(), about.gid());
    entry.insert("owner_id".into(), json!(about.uid()));
    entry.insert("owner".into(), json!(owner));
    entry.insert("group_id".into(), json!(about.gid()));
    entry.insert("group".into(), json!(group));
    entry.insert(
        "mode".into(),
        json!(format!("{:04o}", about.mode() & 0o7777)),
    );
    entry.insert("inode".into(), json!(about.ino()));
    if kind.is_symlink() {
        entry.insert(
            "link_target".into(),
            json!(std::fs::read_link(path)
                .ok()
                .map(|t| t.display().to_string())),
        );
    }
    #[cfg(target_os = "macos")]
    let flags = {
        use std::os::macos::fs::MetadataExt as MacMetadataExt;
        about.st_flags()
    };
    #[cfg(not(target_os = "macos"))]
    let flags = 0u32;
    let words = flag_words(flags, &name);
    if !words.is_empty() {
        entry.insert("flags".into(), json!(words));
    }
    if kind.is_file() && may_be_program(path, about.mode()) {
        let mut head = [0u8; 4];
        let read = std::fs::File::open(path).and_then(|mut file| {
            use std::io::Read;
            file.read(&mut head)
        });
        match read {
            Ok(n) if is_program(&head[..n]) => {
                entry.insert("program".into(), json!(true));
                if about.len() <= HASH_LIMIT {
                    match forensickle_core::hash::hash_file_all(path) {
                        Ok(hashes) => {
                            entry.insert("md5".into(), json!(hashes.md5));
                            entry.insert("sha1".into(), json!(hashes.sha1));
                            entry.insert("sha256".into(), json!(hashes.sha256));
                        }
                        Err(why) => {
                            entry.insert("error".into(), json!(format!("cannot hash: {why}")));
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(why) => {
                entry.insert("error".into(), json!(format!("cannot read: {why}")));
            }
        }
    }
    entry
}

#[cfg(windows)]
fn describe(_path: &Path, _about: &std::fs::Metadata) -> Map<String, Value> {
    Map::new()
}

/// Walks `scope`, giving each entry to `sink` as it is made. Returns the
/// count made, and whether the ceiling stopped it.
#[cfg(not(windows))]
pub fn walk(
    scope: &Scope,
    sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
) -> Result<(usize, bool), LiveError> {
    use std::os::unix::fs::MetadataExt;
    let waiting: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    for root in &scope.roots {
        if let Ok(about) = std::fs::symlink_metadata(root) {
            if about.is_dir() {
                waiting.lock().unwrap().push(root.clone());
            }
        }
    }
    let busy = AtomicUsize::new(0);
    let made = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    let (send, receive) = mpsc::channel::<Value>();
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let outcome = std::thread::scope(|threads| {
        for _ in 0..workers {
            let send = send.clone();
            let (waiting, busy, made, stopped) = (&waiting, &busy, &made, &stopped);
            threads.spawn(move || loop {
                let next = {
                    let mut waiting = waiting.lock().unwrap();
                    let next = waiting.pop();
                    if next.is_some() {
                        busy.fetch_add(1, Ordering::SeqCst);
                    }
                    next
                };
                let Some(folder) = next else {
                    if busy.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                let mut folders = Vec::new();
                if !stopped.load(Ordering::Relaxed) {
                    match std::fs::read_dir(&folder) {
                        Ok(items) => {
                            for item in items.flatten() {
                                if made.fetch_add(1, Ordering::Relaxed) >= scope.most {
                                    stopped.store(true, Ordering::Relaxed);
                                    break;
                                }
                                let path = item.path();
                                let Ok(about) = std::fs::symlink_metadata(&path) else {
                                    continue;
                                };
                                let entry = describe(&path, &about);
                                let _ = send.send(Value::Object(entry));
                                if about.is_dir()
                                    && !scope.skipped.iter().any(|s| *s == path)
                                    && scope
                                        .devices
                                        .as_ref()
                                        .is_none_or(|devices| devices.contains(&about.dev()))
                                {
                                    folders.push(path);
                                }
                            }
                        }
                        Err(why) => {
                            let mut entry: Map<String, Value> = FIELDS
                                .iter()
                                .map(|field| (field.to_string(), Value::Null))
                                .collect();
                            entry.insert("path".into(), json!(folder.display().to_string()));
                            entry.insert("kind".into(), json!("folder"));
                            entry.insert("error".into(), json!(format!("cannot list: {why}")));
                            let _ = send.send(Value::Object(entry));
                        }
                    }
                }
                waiting.lock().unwrap().append(&mut folders);
                busy.fetch_sub(1, Ordering::SeqCst);
            });
        }
        drop(send);
        // The one thread that writes takes the entries as they come.
        let mut count = 0usize;
        let mut failed: Option<LiveError> = None;
        for entry in receive {
            if failed.is_some() {
                continue;
            }
            count += 1;
            if let Err(why) = sink(entry) {
                failed = Some(why);
                stopped.store(true, Ordering::Relaxed);
            }
        }
        match failed {
            Some(why) => Err(why),
            None => Ok(count),
        }
    })?;
    Ok((outcome, stopped.load(Ordering::Relaxed)))
}

pub struct FileListing;

impl LiveCollector for FileListing {
    fn artifact_id(&self) -> &'static str {
        "file_listing"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut all = Vec::new();
        self.collect_each(&mut |entry| {
            all.push(entry);
            Ok(())
        })?;
        Ok(all)
    }

    fn collect_each(
        &self,
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        #[cfg(windows)]
        {
            let _ = sink;
            return Err(LiveError::Failed(
                "the file listing is for macOS and Linux; Windows has the file table".into(),
            ));
        }
        #[cfg(not(windows))]
        {
            let scope = Scope::machine();
            let (_, stopped) = walk(&scope, sink)?;
            if stopped {
                sink(Value::Object(
                    FIELDS
                        .iter()
                        .map(|field| (field.to_string(), Value::Null))
                        .chain([(
                            "error".to_string(),
                            json!(format!(
                                "the listing stopped at {MOST} entries; the rest of the machine is not listed"
                            )),
                        )])
                        .collect(),
                ))?;
            }
            Ok(())
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn everything_under_a_root_is_listed_and_programs_are_hashed() {
        let dir = std::env::temp_dir().join(format!("forensickle-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("inner/.hidden")).unwrap();
        std::fs::write(dir.join("notes.txt"), b"plain").unwrap();
        let program = dir.join("inner/tool");
        std::fs::write(&program, [0x7f, b'E', b'L', b'F', 1, 2, 3]).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = dir.join("inner/run.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("notes.txt", dir.join("alias")).unwrap();
        std::fs::create_dir_all(dir.join("skipped/deep")).unwrap();
        std::fs::write(dir.join("skipped/deep/x"), b"x").unwrap();

        let scope = Scope {
            roots: vec![dir.clone()],
            skipped: vec![dir.join("skipped")],
            devices: None,
            most: MOST,
        };
        let mut entries = Vec::new();
        let (count, stopped) = walk(&scope, &mut |e| {
            entries.push(e);
            Ok(())
        })
        .unwrap();
        assert!(!stopped);
        assert_eq!(count, entries.len());
        forensickle_parsers::assert_declared_fields("file_listing", FileListing.fields(), &entries);
        let by_name = |name: &str| {
            entries
                .iter()
                .find(|e| e["name"] == name)
                .unwrap_or_else(|| panic!("{name}"))
        };
        assert_eq!(by_name("notes.txt")["kind"], "file");
        assert_eq!(by_name("notes.txt")["size"], 5);
        assert!(by_name("notes.txt")["program"].is_null());
        assert_eq!(by_name("inner")["kind"], "folder");
        let tool = by_name("tool");
        assert_eq!(
            (&tool["program"], &tool["mode"]),
            (&json!(true), &json!("0755"))
        );
        assert_eq!(tool["sha256"].as_str().unwrap().len(), 64);
        // A script may be run, but does not begin as a program does.
        assert!(by_name("run.sh")["program"].is_null());
        let alias = by_name("alias");
        assert_eq!(
            (&alias["kind"], &alias["link_target"]),
            (&json!("link"), &json!("notes.txt"))
        );
        assert!(by_name(".hidden")["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "dot"));
        assert!(by_name("notes.txt")["owner"].is_string());
        assert!(by_name("notes.txt")["modified"].as_i64().unwrap() > 1_600_000_000_000);
        // The skipped folder is listed, and nothing in it.
        assert!(entries.iter().any(|e| e["name"] == "skipped"));
        assert!(!entries
            .iter()
            .any(|e| e["name"] == "deep" || e["name"] == "x"));

        // The ceiling stops the walk and says so.
        let small = Scope {
            most: 2,
            ..Scope {
                roots: vec![dir.clone()],
                skipped: vec![],
                devices: None,
                most: 2,
            }
        };
        let mut few = 0;
        let (_, stopped) = walk(&small, &mut |_| {
            few += 1;
            Ok(())
        })
        .unwrap();
        assert!(stopped && few <= 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_programs_first_bytes_are_known() {
        assert!(is_program(&[0xcf, 0xfa, 0xed, 0xfe, 0]));
        assert!(is_program(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(is_program(b"MZ\x90\x00"));
        assert!(!is_program(b"#!/b"));
        assert!(!is_program(b"MZ"));
        assert_eq!(flag_words(0x8002, "x"), ["hidden", "immutable"]);
        assert_eq!(flag_words(0, ".x"), ["dot"]);
        assert!(may_be_program(Path::new("/a/lib.dylib"), 0o644));
        assert!(!may_be_program(Path::new("/a/notes.txt"), 0o644));
        assert!(may_be_program(Path::new("/usr/lib/libssl.so.3"), 0o644));
        assert!(may_be_program(Path::new("/usr/lib/libc.so.6.1"), 0o644));
        assert!(!may_be_program(Path::new("/etc/ld.so.conf"), 0o644));
        assert!(!may_be_program(Path::new("/a/notes.so.txt"), 0o644));
    }
}
