//! Three things asked of a running Mac that say how a program might
//! have been made to do what it was not written to.
//!
//! `process_environment`: what each running process was given when it
//! was started, as the kernel keeps it. A variable is how a program is
//! told to load a library that is not its own (`DYLD_INSERT_LIBRARIES`),
//! to send what it fetches through another machine, or where to look
//! for the programs it runs. One entry for each variable of each
//! process; a process the kernel will not give has one, with the
//! reason.
//!   pid, process_name
//!   variable, value
//!   error
//!
//! `setuid_programs`: the programs that run as their owner or their
//! group whoever starts them. macOS has a few of its own; one that is
//! owned by root and is nobody's is how an ordinary account becomes
//! root again. The folders programs are kept in and every user's own
//! are looked through, on the volume each is on and no other.
//!   path, name
//!   setuid, setgid      which of the two it has
//!   mode                its permissions, in octal
//!   owner_id, owner, group_id, group
//!   size
//!   created, modified, changed   UTC epoch ms
//!   md5, sha1, sha256
//!   error
//!
//! `disk_images`: the disk images attached now, by the system's own
//! `hdiutil`. What is on an image is on no disk once it is detached,
//! and the image may be anywhere, a download or a share.
//!   image_path          the file that is attached
//!   image_type          as the system names its kind
//!   encrypted, writeable, removable
//!   size                in bytes
//!   owner_id            who attached it
//!   process_id          the process that serves it
//!   devices             the devices it is attached as
//!   mount_points        where its volumes are mounted
//!   error
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const ENVIRONMENT_FIELDS: [&str; 5] = ["pid", "process_name", "variable", "value", "error"];

const SETUID_FIELDS: [&str; 17] = [
    "path", "name", "setuid", "setgid", "mode", "owner_id", "owner", "group_id", "group", "size",
    "created", "modified", "changed", "md5", "sha1", "sha256", "error",
];

const IMAGE_FIELDS: [&str; 11] = [
    "image_path",
    "image_type",
    "encrypted",
    "writeable",
    "removable",
    "size",
    "owner_id",
    "process_id",
    "devices",
    "mount_points",
    "error",
];

fn blank(fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

/// What a process was started with, from what the kernel keeps of it:
/// a count of its arguments, the path it was started by, the arguments
/// and then the variables, each ended by a nought.
fn variables(kept: &[u8]) -> Option<Vec<(String, String)>> {
    let count = i32::from_ne_bytes(kept.get(..4)?.try_into().ok()?);
    let mut rest = kept.get(4..)?;
    // The path, and the noughts that fill out after it.
    let end = rest.iter().position(|byte| *byte == 0)?;
    rest = &rest[end..];
    let start = rest
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(rest.len());
    rest = &rest[start..];
    let mut texts = rest.split(|byte| *byte == 0);
    for _ in 0..count.max(0) {
        texts.next()?;
    }
    let mut found = Vec::new();
    for text in texts {
        // An empty one ends them.
        if text.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(text);
        if let Some((name, value)) = text.split_once('=') {
            found.push((name.to_string(), value.to_string()));
        }
    }
    Some(found)
}

fn environment_entries(
    pid: u32,
    name: &str,
    found: Result<Vec<(String, String)>, String>,
    out: &mut Vec<Value>,
) {
    let mut start = blank(&ENVIRONMENT_FIELDS);
    start.insert("pid".into(), json!(pid));
    start.insert("process_name".into(), json!(name));
    match found {
        Ok(found) => {
            for (variable, value) in found {
                let mut entry = start.clone();
                entry.insert("variable".into(), json!(variable));
                entry.insert("value".into(), json!(value));
                out.push(Value::Object(entry));
            }
        }
        Err(why) => {
            start.insert("error".into(), json!(why));
            out.push(Value::Object(start));
        }
    }
}

/// One entry for each image in what `hdiutil info -plist` answered.
fn images_of(answer: &[u8]) -> Vec<Value> {
    let listed = match forensickle_parsers::plist_json(answer) {
        Ok(listed) => listed,
        Err(why) => {
            let mut entry = blank(&IMAGE_FIELDS);
            entry.insert(
                "error".into(),
                json!(format!("the list of images could not be read: {why}")),
            );
            return vec![Value::Object(entry)];
        }
    };
    let mut entries = Vec::new();
    for image in listed["images"].as_array().into_iter().flatten() {
        let mut entry = blank(&IMAGE_FIELDS);
        entry.insert("image_path".into(), image["image-path"].clone());
        entry.insert("image_type".into(), image["image-type"].clone());
        entry.insert("encrypted".into(), image["image-encrypted"].clone());
        entry.insert("writeable".into(), image["writeable"].clone());
        entry.insert("removable".into(), image["removable"].clone());
        let size = image["blockcount"]
            .as_i64()
            .zip(image["blocksize"].as_i64())
            .map(|(count, size)| count.saturating_mul(size));
        entry.insert("size".into(), json!(size));
        entry.insert("owner_id".into(), image["owner-uid"].clone());
        entry.insert("process_id".into(), image["process-id"].clone());
        let parts = image["system-entities"].as_array();
        let of = |key: &str| -> Vec<Value> {
            parts
                .into_iter()
                .flatten()
                .filter_map(|part| part[key].as_str())
                .map(|text| json!(text))
                .collect()
        };
        entry.insert("devices".into(), json!(of("dev-entry")));
        entry.insert("mount_points".into(), json!(of("mount-point")));
        entries.push(Value::Object(entry));
    }
    entries
}

pub struct ProcessEnvironment;

impl LiveCollector for ProcessEnvironment {
    fn artifact_id(&self) -> &'static str {
        "process_environment"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ENVIRONMENT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::environment()
    }
}

pub struct SetuidPrograms;

impl LiveCollector for SetuidPrograms {
    fn artifact_id(&self) -> &'static str {
        "setuid_programs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETUID_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(native::setuid())
    }
}

pub struct DiskImages;

impl LiveCollector for DiskImages {
    fn artifact_id(&self) -> &'static str {
        "disk_images"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &IMAGE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::images()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::CStr;
    use std::mem::size_of;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use super::*;

    /// The folders programs are kept in, and every user's own.
    const PLACES: [&str; 8] = [
        "/bin",
        "/sbin",
        "/usr",
        "/opt",
        "/Library",
        "/Applications",
        "/Users",
        "/private/var/root",
    ];
    /// The most files looked at in all.
    const MOST: usize = 5_000_000;

    pub fn environment() -> Result<Vec<Value>, LiveError> {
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

        // The most the kernel keeps of one process.
        let mut most: libc::c_int = 0;
        let mut length = size_of::<libc::c_int>();
        let mut name = [libc::CTL_KERN, libc::KERN_ARGMAX];
        // SAFETY: the name has two parts and the answer is one number.
        unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                2,
                (&mut most as *mut libc::c_int).cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            );
        }
        let most = if most > 0 { most as usize } else { 1 << 20 };

        let mut out = Vec::new();
        let mut kept = vec![0u8; most];
        for pid in pids {
            if pid <= 0 {
                continue;
            }
            let mut called = [0u8; 256];
            // SAFETY: the buffer is as long as is said.
            let named =
                unsafe { libc::proc_name(pid, called.as_mut_ptr().cast(), called.len() as u32) };
            let called = String::from_utf8_lossy(&called[..named.max(0) as usize]).into_owned();
            let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
            let mut length = kept.len();
            // SAFETY: the buffer is `length` long, and the call fills no
            // more and says how much it filled.
            let answer = unsafe {
                libc::sysctl(
                    name.as_mut_ptr(),
                    3,
                    kept.as_mut_ptr().cast(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            };
            let found = if answer != 0 {
                Err(std::io::Error::last_os_error().to_string())
            } else {
                variables(&kept[..length.min(kept.len())])
                    .ok_or_else(|| "what the kernel keeps of it could not be read".to_string())
            };
            environment_entries(pid as u32, &called, found, &mut out);
        }
        Ok(out)
    }

    fn owner(id: u32) -> Option<String> {
        // SAFETY: the call gives a record of its own, or nothing; the
        // name is copied out before anything else is asked.
        unsafe {
            let record = libc::getpwuid(id);
            if record.is_null() || (*record).pw_name.is_null() {
                return None;
            }
            Some(
                CStr::from_ptr((*record).pw_name)
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    fn group(id: u32) -> Option<String> {
        // SAFETY: as for `owner`.
        unsafe {
            let record = libc::getgrgid(id);
            if record.is_null() || (*record).gr_name.is_null() {
                return None;
            }
            Some(
                CStr::from_ptr((*record).gr_name)
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    fn milliseconds(seconds: i64, nanoseconds: i64) -> i64 {
        seconds * 1000 + nanoseconds / 1_000_000
    }

    pub fn setuid() -> Vec<Value> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Mutex;

        // The folders still to be looked in, each with the volume it
        // was reached on; and how many are being looked in now, so
        // that a worker that finds none waiting knows whether more may
        // yet come.
        let waiting: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());
        for place in PLACES {
            if let Ok(top) = std::fs::symlink_metadata(place) {
                waiting
                    .lock()
                    .unwrap()
                    .push((PathBuf::from(place), top.dev()));
            }
        }
        let busy = AtomicUsize::new(0);
        let seen = AtomicUsize::new(0);
        let stopped = AtomicBool::new(false);
        let all: Mutex<Vec<(PathBuf, std::fs::Metadata)>> = Mutex::new(Vec::new());
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let next = {
                        let mut waiting = waiting.lock().unwrap();
                        let next = waiting.pop();
                        if next.is_some() {
                            busy.fetch_add(1, Ordering::SeqCst);
                        }
                        next
                    };
                    let Some((folder, volume)) = next else {
                        if busy.load(Ordering::SeqCst) == 0 {
                            break;
                        }
                        std::thread::yield_now();
                        continue;
                    };
                    let mut folders = Vec::new();
                    let mut found = Vec::new();
                    if !stopped.load(Ordering::Relaxed) {
                        for item in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
                            if seen.fetch_add(1, Ordering::Relaxed) >= MOST {
                                stopped.store(true, Ordering::Relaxed);
                                break;
                            }
                            // A link is not followed, and no other
                            // volume is gone on to.
                            let Ok(about) = item.metadata() else {
                                continue;
                            };
                            if about.dev() != volume {
                                continue;
                            }
                            if about.is_dir() {
                                folders.push((item.path(), volume));
                            } else if about.is_file() && about.mode() & 0o6000 != 0 {
                                found.push((item.path(), about));
                            }
                        }
                    }
                    if !found.is_empty() {
                        all.lock().unwrap().append(&mut found);
                    }
                    waiting.lock().unwrap().append(&mut folders);
                    busy.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let mut found = all.into_inner().unwrap();
        let cut_short = stopped.load(Ordering::Relaxed);
        found.sort_by(|one, other| one.0.cmp(&other.0));
        let paths: Vec<String> = found
            .iter()
            .map(|(path, _)| path.to_string_lossy().into_owned())
            .collect();
        let facts = crate::exe::examine(paths.iter().map(String::as_str));
        let mut entries = Vec::new();
        for ((path, about), text) in found.iter().zip(&paths) {
            let mut entry = blank(&SETUID_FIELDS);
            entry.insert("path".into(), json!(text));
            entry.insert(
                "name".into(),
                json!(Path::new(path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())),
            );
            entry.insert("setuid".into(), json!(about.mode() & 0o4000 != 0));
            entry.insert("setgid".into(), json!(about.mode() & 0o2000 != 0));
            entry.insert(
                "mode".into(),
                json!(format!("{:04o}", about.mode() & 0o7777)),
            );
            entry.insert("owner_id".into(), json!(about.uid()));
            entry.insert("owner".into(), json!(owner(about.uid())));
            entry.insert("group_id".into(), json!(about.gid()));
            entry.insert("group".into(), json!(group(about.gid())));
            entry.insert("size".into(), json!(about.size()));
            entry.insert(
                "created".into(),
                json!(about
                    .created()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|since| since.as_millis() as i64)),
            );
            entry.insert(
                "modified".into(),
                json!(milliseconds(about.mtime(), about.mtime_nsec())),
            );
            entry.insert(
                "changed".into(),
                json!(milliseconds(about.ctime(), about.ctime_nsec())),
            );
            if let Some(digests) = facts.get(text).and_then(|facts| facts.digests.as_ref()) {
                entry.insert("md5".into(), json!(digests.md5));
                entry.insert("sha1".into(), json!(digests.sha1));
                entry.insert("sha256".into(), json!(digests.sha256));
            }
            entries.push(Value::Object(entry));
        }
        if cut_short {
            let mut entry = blank(&SETUID_FIELDS);
            entry.insert(
                "error".into(),
                json!(format!(
                    "the search stopped after {MOST} files; there may be more"
                )),
            );
            entries.push(Value::Object(entry));
        }
        entries
    }

    pub fn images() -> Result<Vec<Value>, LiveError> {
        let answer = std::process::Command::new("/usr/bin/hdiutil")
            .args(["info", "-plist"])
            .output()
            .map_err(|source| LiveError::Command {
                command: "hdiutil info -plist".into(),
                source,
            })?;
        if !answer.status.success() {
            return Err(LiveError::Failed(
                "hdiutil would not list the images attached".into(),
            ));
        }
        Ok(images_of(&answer.stdout))
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn environment() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }

    pub fn setuid() -> Vec<Value> {
        Vec::new()
    }

    pub fn images() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_process_was_given_is_read_after_its_arguments() {
        let mut kept = 2i32.to_ne_bytes().to_vec();
        kept.extend_from_slice(b"/usr/local/bin/exampled\0\0\0\0");
        kept.extend_from_slice(b"exampled\0--quiet\0");
        kept.extend_from_slice(
            b"PATH=/usr/bin:/bin\0DYLD_INSERT_LIBRARIES=/private/tmp/odd.dylib\0",
        );
        kept.extend_from_slice(b"EMPTY=\0\0ptr_munge=\0");
        let found = variables(&kept).unwrap();
        assert_eq!(
            found,
            [
                ("PATH".to_string(), "/usr/bin:/bin".to_string()),
                (
                    "DYLD_INSERT_LIBRARIES".to_string(),
                    "/private/tmp/odd.dylib".to_string()
                ),
                ("EMPTY".to_string(), String::new()),
            ]
        );
        let mut out = Vec::new();
        environment_entries(4242, "exampled", Ok(found), &mut out);
        environment_entries(
            1,
            "launchd",
            Err("Operation not permitted".into()),
            &mut out,
        );
        forensickle_parsers::assert_declared_fields(
            "process_environment",
            ProcessEnvironment.fields(),
            &out,
        );
        assert_eq!(out.len(), 4);
        assert_eq!(
            (&out[1]["pid"], &out[1]["variable"], &out[1]["value"]),
            (
                &json!(4242),
                &json!("DYLD_INSERT_LIBRARIES"),
                &json!("/private/tmp/odd.dylib")
            )
        );
        assert_eq!(
            (&out[3]["process_name"], &out[3]["variable"]),
            (&json!("launchd"), &Value::Null)
        );
        assert!(out[3]["error"].is_string());
        // What is cut short is not read.
        assert_eq!(variables(&kept[..2]), None);
    }

    #[test]
    fn an_attached_image_is_an_entry_with_where_it_is_mounted() {
        let answer = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>images</key><array><dict>
<key>image-path</key><string>/Users/ada/Downloads/Example.dmg</string>
<key>image-type</key><string>read-only disk image</string>
<key>image-encrypted</key><false/>
<key>writeable</key><false/>
<key>removable</key><true/>
<key>blockcount</key><integer>2048</integer>
<key>blocksize</key><integer>512</integer>
<key>owner-uid</key><integer>501</integer>
<key>process-id</key><integer>4242</integer>
<key>system-entities</key><array>
<dict><key>dev-entry</key><string>/dev/disk9</string></dict>
<dict><key>dev-entry</key><string>/dev/disk9s1</string><key>mount-point</key><string>/Volumes/Example</string></dict>
</array>
</dict></array></dict></plist>"#;
        let mut entries = images_of(answer);
        entries.extend(images_of(b"nothing of the kind"));
        forensickle_parsers::assert_declared_fields("disk_images", DiskImages.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let image = &entries[0];
        assert_eq!(image["image_path"], "/Users/ada/Downloads/Example.dmg");
        assert_eq!(
            (&image["encrypted"], &image["removable"], &image["size"]),
            (&json!(false), &json!(true), &json!(1_048_576))
        );
        assert_eq!(
            (&image["owner_id"], &image["process_id"]),
            (&json!(501), &json!(4242))
        );
        assert_eq!(image["devices"], json!(["/dev/disk9", "/dev/disk9s1"]));
        assert_eq!(image["mount_points"], json!(["/Volumes/Example"]));
        assert!(entries[1]["error"].is_string());
    }

    /// Prints counts of what this Mac gives for the three.
    #[test]
    #[ignore]
    #[cfg(target_os = "macos")]
    fn real() {
        let started = std::time::Instant::now();
        let given = ProcessEnvironment.collect().unwrap();
        let refused = given.iter().filter(|entry| entry["error"].is_string());
        let mut pids: Vec<_> = given.iter().map(|entry| entry["pid"].as_u64()).collect();
        pids.dedup();
        println!(
            "environment: {} entries, {} processes, {} refused, in {:?}",
            given.len(),
            pids.len(),
            refused.count(),
            started.elapsed()
        );
        if std::env::var("FS_ENVIRONMENT_PIDS").is_ok() {
            // The process and the variable's name, never its value.
            for entry in given.iter().filter(|entry| entry["error"].is_null()) {
                println!("ENV {} {}", entry["pid"], entry["variable"]);
            }
        }
        let started = std::time::Instant::now();
        let programs = SetuidPrograms.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "setuid_programs",
            SetuidPrograms.fields(),
            &programs,
        );
        println!("setuid: {} in {:?}", programs.len(), started.elapsed());
        if std::env::var("FS_SETUID_PATHS").is_ok() {
            for program in &programs {
                println!(
                    "SETUID {} {} {}",
                    program["path"].as_str().unwrap_or("-"),
                    program["mode"].as_str().unwrap_or("-"),
                    program["owner"].as_str().unwrap_or("-")
                );
            }
        }
        let images = DiskImages.collect().unwrap();
        println!("images: {}", images.len());
    }
}
