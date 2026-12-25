//! Files as they were: earlier states of chosen files, read out of the
//! volume shadow copies a machine has.
//!
//! A shadow copy holds a volume as it was when the copy was made.
//! `volume_shadow_copies` lists the copies. This looks inside each one
//! for the files an investigation most often wants an earlier state of,
//! says which of them differ from the file as it is now, and keeps those
//! in the package: a registry hive before a change, an event log before
//! it was cleared, a prefetch file since deleted.
//!
//! What is looked for, in every copy:
//!
//!   registry        the machine's hives (`SYSTEM`, `SOFTWARE`, `SAM`,
//!                   `SECURITY`, `DEFAULT`) and `Amcache.hve`, each user's
//!                   `NTUSER.DAT` and `UsrClass.dat`, and the log files
//!                   beside each, without which a hive may not be whole
//!   event logs      every `.evtx` in the logs folder
//!   usage monitor   `SRUDB.dat`
//!   prefetch        every `.pf`
//!
//! The file table is not among them: it cannot be read as a file, in a
//! copy or out of one.
//!
//! A copy is read through its device
//! (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\...`), which Windows
//! serves as a volume of its own. Nothing is mounted, no drive letter is
//! given and nothing is changed. A file in a copy is not in use by
//! anything, so it is read as an ordinary file.
//!
//! A package must not grow by a whole volume for each copy, so a file is
//! kept only where it tells something new:
//!
//!   - not where it has the size and the modified time of the file as it
//!     is now on the volume: it has not changed since the copy was made;
//!   - not where a later copy has the same file with the same size and
//!     modified time: that one is kept, and this entry says which it is.
//!
//! Size and time are compared and not contents, since a hive in use
//! cannot be read to compare it and reading every copy of every file
//! twice would take as long as keeping them. A file changed without its
//! size or time changing would be passed over; Windows writes the time
//! whenever it writes the file.
//!
//! A kept file is named in the package and the manifest by its path in
//! the copy, device and all, so it cannot be taken for the file on the
//! volume: `original_path` begins `\\?\GLOBALROOT\Device\
//! HarddiskVolumeShadowCopy`, and `extract` writes it under a folder of
//! that name. Each is hashed as any kept source is.
//!
//! One entry for each file found in each copy. Entry fields:
//!   copy_id, copy_number, copy_created
//!                   the copy: its identifier, the number at the end of
//!                   its device, and when it was made (UTC epoch ms)
//!   drive           the drive the copy is of
//!   group           which of the kinds above the file is
//!   path            where the file is on that drive
//!   shadow_path     where it was read from: its path in the copy
//!   size            its size in the copy, in bytes
//!   created, modified, accessed
//!                   its times in the copy, UTC epoch ms
//!   live_found      whether the file is on the volume now
//!   live_size, live_modified
//!                   its size and modified time there
//!   state           `differs from the file now`, `not on the volume
//!                   now`, `same as the file now`, or `same as in a later
//!                   copy`
//!   same_as_copy    for the last: the number of the copy whose file is
//!                   kept in place of this one
//!   keep            true if this file is one to keep
//!   error           why a file's details could not be read
//!
//! Needs administrator rights, as reading a copy does.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct ShadowCopyFiles;

const FIELDS: [&str; 18] = [
    "copy_id",
    "copy_number",
    "copy_created",
    "drive",
    "group",
    "path",
    "shadow_path",
    "size",
    "created",
    "modified",
    "accessed",
    "live_found",
    "live_size",
    "live_modified",
    "state",
    "same_as_copy",
    "keep",
    "error",
];

/// What is looked for: the kind, and a path from the top of the volume.
/// A `*` stands for any run of characters in one name.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const WANTED: [(&str, &str); 26] = [
    ("registry", r"Windows\System32\config\SYSTEM"),
    ("registry", r"Windows\System32\config\SYSTEM.LOG*"),
    ("registry", r"Windows\System32\config\SOFTWARE"),
    ("registry", r"Windows\System32\config\SOFTWARE.LOG*"),
    ("registry", r"Windows\System32\config\SAM"),
    ("registry", r"Windows\System32\config\SAM.LOG*"),
    ("registry", r"Windows\System32\config\SECURITY"),
    ("registry", r"Windows\System32\config\SECURITY.LOG*"),
    ("registry", r"Windows\System32\config\DEFAULT"),
    ("registry", r"Windows\System32\config\DEFAULT.LOG*"),
    ("registry", r"Windows\AppCompat\Programs\Amcache.hve"),
    ("registry", r"Windows\AppCompat\Programs\Amcache.hve.LOG*"),
    ("registry", r"Users\*\NTUSER.DAT"),
    ("registry", r"Users\*\ntuser.dat.LOG*"),
    (
        "registry",
        r"Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat",
    ),
    (
        "registry",
        r"Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat.LOG*",
    ),
    ("registry", r"Windows\ServiceProfiles\*\NTUSER.DAT"),
    ("registry", r"Windows\ServiceProfiles\*\ntuser.dat.LOG*"),
    ("event logs", r"Windows\System32\winevt\Logs\*.evtx"),
    ("usage monitor", r"Windows\System32\sru\SRUDB.dat"),
    ("usage monitor", r"Windows\System32\sru\*.log"),
    ("usage monitor", r"Windows\System32\sru\*.chk"),
    ("usage monitor", r"Windows\System32\sru\*.jrs"),
    ("prefetch", r"Windows\Prefetch\*.pf"),
    ("prefetch", r"Windows\Prefetch\*.db"),
    ("prefetch", r"Windows\Prefetch\Layout.ini"),
];

/// One shadow copy to look in.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
struct Copy {
    id: Option<String>,
    number: Option<u64>,
    created: Option<i64>,
    /// The drive it is a copy of, as `C:`.
    drive: Option<String>,
    /// The top of the copy, and of the volume as it is now.
    root: PathBuf,
    live: Option<PathBuf>,
}

impl LiveCollector for ShadowCopyFiles {
    fn artifact_id(&self) -> &'static str {
        "shadow_copy_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let found = crate::win_shadow::shadow_copies().map_err(LiveError::Failed)?;
            let listed =
                crate::shadow_copies::entries(&found.copies, &found.storage, &found.volumes);
            Ok(survey(&copies_of(&listed)))
        }
        #[cfg(not(windows))]
        {
            Err(LiveError::Failed(
                "shadow copies are a Windows artifact".to_string(),
            ))
        }
    }

    /// The files to keep: those that tell something the volume as it is
    /// now, and the later copies, do not.
    fn found_files(&self, entries: &[Value]) -> Option<Vec<String>> {
        Some(
            entries
                .iter()
                .filter(|entry| entry["keep"] == true)
                .filter_map(|entry| entry["shadow_path"].as_str())
                .map(str::to_string)
                .collect(),
        )
    }
}

/// The copies to look in, from what `volume_shadow_copies` reports: each
/// finished copy that has a device to read it through.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn copies_of(listed: &[Value]) -> Vec<Copy> {
    listed
        .iter()
        .filter(|entry| entry["record"] == "shadow copy")
        .filter_map(|entry| {
            let device = entry["device"].as_str()?;
            let drive = entry["drive"]
                .as_str()
                .map(|drive| drive.trim_end_matches('\\').to_string())
                .filter(|drive| !drive.is_empty());
            Some(Copy {
                id: entry["id"].as_str().map(str::to_string),
                number: entry["number"].as_u64(),
                created: entry["created"].as_i64(),
                root: PathBuf::from(format!(r"{}\", device.trim_end_matches('\\'))),
                live: drive
                    .as_ref()
                    .map(|drive| PathBuf::from(format!(r"{drive}\"))),
                drive,
            })
        })
        .collect()
}

/// Whether `name` is matched by `pattern`, in which a `*` stands for any
/// run of characters. Letters match whatever their case, as Windows
/// names do.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_lowercase(), name.to_lowercase());
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        // No `*`: the whole name.
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// The files under `root` a pattern names, each as its path from `root`
/// in the names the folders really have.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn found_under(root: &Path, pattern: &str) -> Vec<String> {
    let mut reached = vec![String::new()];
    let names: Vec<&str> = pattern.split('\\').collect();
    for (index, name) in names.iter().enumerate() {
        let last = index + 1 == names.len();
        let mut next = Vec::new();
        for folder in &reached {
            let Ok(listing) = std::fs::read_dir(root.join(folder)) else {
                continue;
            };
            for entry in listing.flatten() {
                let own = entry.file_name().to_string_lossy().into_owned();
                if !matches(name, &own) {
                    continue;
                }
                let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if is_folder != last {
                    next.push(if folder.is_empty() {
                        own
                    } else {
                        format!(r"{folder}\{own}")
                    });
                }
            }
        }
        reached = next;
    }
    reached.sort_by_key(|path| path.to_lowercase());
    reached
}

/// A file's size and its modified time, if it can be asked.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn size_and_time(path: &Path) -> Option<(u64, Option<i64>)> {
    let metadata = std::fs::metadata(path).ok()?;
    metadata.is_file().then(|| {
        (
            metadata.len(),
            metadata
                .modified()
                .ok()
                .map(forensickle_core::time::epoch_ms),
        )
    })
}

/// Looks in each copy for the files wanted and says of each whether it is
/// one to keep. The copies are gone through from the latest made to the
/// earliest, so that of several copies holding the same state of a file
/// the latest is the one kept.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn survey(copies: &[Copy]) -> Vec<Value> {
    let mut order: Vec<&Copy> = copies.iter().collect();
    order.sort_by_key(|copy| std::cmp::Reverse((copy.created, copy.number)));
    // The copy that keeps each state of each file: drive, path, size and
    // modified time, to the number of that copy.
    let mut kept: HashMap<(String, String, u64, Option<i64>), Option<u64>> = HashMap::new();
    let mut entries = Vec::new();
    for copy in order {
        for (group, pattern) in WANTED {
            for relative in found_under(&copy.root, pattern) {
                let mut entry = Map::new();
                for field in FIELDS {
                    entry.insert(field.to_string(), Value::Null);
                }
                let in_copy = copy.root.join(&relative);
                let path = match &copy.drive {
                    Some(drive) => format!(r"{drive}\{relative}"),
                    None => format!(r"\{relative}"),
                };
                entry.insert("copy_id".into(), json!(copy.id));
                entry.insert("copy_number".into(), json!(copy.number));
                entry.insert("copy_created".into(), json!(copy.created));
                entry.insert("drive".into(), json!(copy.drive));
                entry.insert("group".into(), json!(group));
                entry.insert("path".into(), json!(path));
                entry.insert("shadow_path".into(), json!(in_copy.to_string_lossy()));
                entry.insert("keep".into(), json!(false));
                let metadata = match std::fs::metadata(&in_copy) {
                    Ok(metadata) => metadata,
                    Err(e) => {
                        entry.insert("error".into(), json!(e.to_string()));
                        entries.push(Value::Object(entry));
                        continue;
                    }
                };
                let time = |time: std::io::Result<std::time::SystemTime>| {
                    time.ok().map(forensickle_core::time::epoch_ms)
                };
                let (size, modified) = (metadata.len(), time(metadata.modified()));
                entry.insert("size".into(), json!(size));
                entry.insert("created".into(), json!(time(metadata.created())));
                entry.insert("modified".into(), json!(modified));
                entry.insert("accessed".into(), json!(time(metadata.accessed())));

                let live = copy
                    .live
                    .as_ref()
                    .and_then(|live| size_and_time(&live.join(&relative)));
                entry.insert("live_found".into(), json!(live.is_some()));
                if let Some((live_size, live_modified)) = live {
                    entry.insert("live_size".into(), json!(live_size));
                    entry.insert("live_modified".into(), json!(live_modified));
                }
                let key = (
                    copy.drive.clone().unwrap_or_default().to_lowercase(),
                    relative.to_lowercase(),
                    size,
                    modified,
                );
                let state = if live == Some((size, modified)) && modified.is_some() {
                    "same as the file now"
                } else if let Some(holder) = kept.get(&key).filter(|_| modified.is_some()) {
                    entry.insert("same_as_copy".into(), json!(holder));
                    "same as in a later copy"
                } else {
                    kept.insert(key, copy.number);
                    entry.insert("keep".into(), json!(true));
                    if live.is_some() {
                        "differs from the file now"
                    } else {
                        "not on the volume now"
                    }
                };
                entry.insert("state".into(), json!(state));
                entries.push(Value::Object(entry));
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    const MARCH: u64 = 1_772_615_564;

    /// A folder to stand for a volume or a copy of one, emptied first.
    fn volume(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("fs-shadow-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    /// Writes a file under `root` with a modified time `seconds` after a
    /// fixed moment.
    fn put(root: &Path, relative: &str, contents: &[u8], seconds: u64) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(MARCH + seconds))
            .unwrap();
    }

    fn copy(root: &Path, live: &Path, number: u64) -> Copy {
        Copy {
            id: Some(format!("0000000{number}-0000-0000-0000-000000000000")),
            number: Some(number),
            created: Some((MARCH + number * 1000) as i64 * 1000),
            drive: Some("C:".into()),
            root: root.to_path_buf(),
            live: Some(live.to_path_buf()),
        }
    }

    #[test]
    fn a_pattern_matches_names_whatever_their_case() {
        assert!(matches("SYSTEM", "system"));
        assert!(!matches("SYSTEM", "SYSTEM.LOG1"));
        assert!(matches("SYSTEM.LOG*", "SYSTEM.LOG1"));
        assert!(matches("*.evtx", "Security.evtx"));
        assert!(!matches("*.evtx", "Security.evtx.bak"));
        assert!(matches("*", "ada"));
        assert!(matches("a*c*e", "abcde"));
        assert!(!matches("a*c*e", "abde"));
    }

    // The paths are written with backslashes, which only Windows takes
    // for folders.
    #[cfg(windows)]
    #[test]
    fn only_a_state_of_a_file_not_held_elsewhere_is_kept() {
        let (live, older, newer) = (volume("live"), volume("older"), volume("newer"));
        let (system, security, gone, ntuser) = (
            r"Windows\System32\config\SYSTEM",
            r"Windows\System32\winevt\Logs\Security.evtx",
            r"Windows\Prefetch\TOOL.EXE-11111111.pf",
            r"Users\ada\NTUSER.DAT",
        );
        // The hive has not changed since either copy.
        for root in [&live, &older, &newer] {
            put(root, system, b"regf", 0);
        }
        // The log was cleared after the later copy; both copies have it
        // as it was before.
        put(&live, security, b"cleared", 500);
        put(&older, security, b"the whole log", 100);
        put(&newer, security, b"the whole log", 100);
        // A prefetch file deleted since, in the earlier copy only.
        put(&older, gone, b"MAM", 50);
        // A user's hive in three states.
        put(&live, ntuser, b"now", 300);
        put(&older, ntuser, b"first", 10);
        put(&newer, ntuser, b"second", 200);
        // Not one of the files wanted.
        put(&older, r"Users\ada\Documents\notes.txt", b"notes", 10);

        let copies = [copy(&older, &live, 1), copy(&newer, &live, 2)];
        let entries = survey(&copies);
        let shape: Vec<(u64, &str, &str, bool)> = entries
            .iter()
            .map(|entry| {
                (
                    entry["copy_number"].as_u64().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["state"].as_str().unwrap(),
                    entry["keep"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                // The later copy first.
                (
                    2,
                    r"C:\Windows\System32\config\SYSTEM",
                    "same as the file now",
                    false
                ),
                (
                    2,
                    r"C:\Users\ada\NTUSER.DAT",
                    "differs from the file now",
                    true
                ),
                (
                    2,
                    r"C:\Windows\System32\winevt\Logs\Security.evtx",
                    "differs from the file now",
                    true
                ),
                (
                    1,
                    r"C:\Windows\System32\config\SYSTEM",
                    "same as the file now",
                    false
                ),
                (
                    1,
                    r"C:\Users\ada\NTUSER.DAT",
                    "differs from the file now",
                    true
                ),
                (
                    1,
                    r"C:\Windows\System32\winevt\Logs\Security.evtx",
                    "same as in a later copy",
                    false
                ),
                (
                    1,
                    r"C:\Windows\Prefetch\TOOL.EXE-11111111.pf",
                    "not on the volume now",
                    true
                ),
            ]
        );
        let log = &entries[5];
        assert_eq!(log["same_as_copy"], 2);
        assert_eq!(log["group"], "event logs");
        assert_eq!(log["size"], 13);
        assert_eq!(log["modified"], (MARCH + 100) as i64 * 1000);
        assert_eq!(log["live_size"], 7);
        assert_eq!(log["live_found"], true);
        assert_eq!(entries[6]["live_found"], false);
        assert_eq!(entries[6]["live_size"], Value::Null);
        assert_eq!(
            entries[0]["copy_id"],
            "00000002-0000-0000-0000-000000000000"
        );
        forensickle_parsers::assert_declared_fields("shadow_copy_files", &FIELDS, &entries);

        // What is kept is named by its path in the copy.
        let keep = ShadowCopyFiles.found_files(&entries).unwrap();
        assert_eq!(keep.len(), 4);
        assert!(keep.iter().all(|path| path.contains("fs-shadow-")
            && (path.contains("-older") || path.contains("-newer"))));
        for folder in [live, older, newer] {
            let _ = std::fs::remove_dir_all(folder);
        }
    }

    #[test]
    fn the_copies_to_read_are_the_ones_with_a_device() {
        let listed = [
            json!({"record": "shadow copy", "id": "a", "number": 3, "created": 1000,
                   "device": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3", "drive": "C:"}),
            json!({"record": "shadow copy", "id": "b", "device": null, "drive": "C:"}),
            json!({"record": "storage", "drive": "C:"}),
            json!({"record": "shadow copy", "id": "c", "number": 4,
                   "device": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy4\", "drive": null}),
        ];
        let copies = copies_of(&listed);
        assert_eq!(copies.len(), 2);
        assert_eq!(
            copies[0].root,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\")
        );
        assert_eq!(copies[0].live, Some(PathBuf::from(r"C:\")));
        assert_eq!((copies[0].number, copies[0].created), (Some(3), Some(1000)));
        assert_eq!(
            copies[1].root,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy4\")
        );
        assert_eq!(copies[1].live, None);
    }

    #[test]
    fn a_copy_that_cannot_be_read_gives_nothing() {
        let live = volume("alone");
        let missing = live.join("no such copy");
        assert!(survey(&[copy(&missing, &live, 1)]).is_empty());
        let _ = std::fs::remove_dir_all(live);
    }
}
