//! Looking up, on the endpoint, the files that parsed entries name.
//!
//! Artifacts such as Shimcache and Amcache record a path and say nothing
//! about the file's contents, or only what they were when Windows looked.
//! While the agent is on the endpoint it can go to each path and record
//! what is there now: whether a file exists, its size, its modified time
//! and its hashes, which is what lets an analyst look the file up elsewhere.
//!
//! What is found describes the file at that path at collection time. It is
//! not necessarily the file the artifact recorded: the file may have been
//! replaced since. `on_disk_unchanged` says whether what the artifact
//! recorded still matches, wherever the artifact recorded enough to tell.
//!
//! This is done here and not in a parser because a parser never touches the
//! endpoint: the same parser reads an uploaded hive on a server, where there
//! is no disk to look at and these fields stay empty.

use std::collections::HashMap;
use std::path::Path;

use forensickle_core::{hash, time};
use forensickle_parsers::OnDisk;
use serde_json::{json, Value};

/// A SHA-1 Windows records for a file covers only its start once the file
/// is larger than about 31 MiB, so it is compared for smaller files only.
const HASHED_WHOLE_BELOW: u64 = 31_000_000;

/// What was found at one path.
#[derive(Clone)]
struct Found {
    size: u64,
    modified: Option<i64>,
    hashes: Option<hash::FileHashes>,
}

/// Fills the `on_disk_*` fields of every entry that names a path. Each
/// distinct path is looked at once. Returns notes for the manifest.
pub fn apply(entries: &mut [Value], spec: &OnDisk) -> Vec<String> {
    let mut seen: HashMap<String, Option<Found>> = HashMap::new();
    let (mut found_count, mut unreadable) = (0u32, 0u32);
    for entry in entries.iter_mut() {
        let Some(path) = entry.get(spec.path).and_then(Value::as_str) else {
            continue;
        };
        // Windows sometimes records a path with the prefix that switches off
        // its own path handling. It names the same file.
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        // An ordinary path on a drive. Anything else Windows wrote in the
        // path's place is not a file to look for.
        if !is_drive_path(path) {
            continue;
        }
        let key = path.to_lowercase();
        let found = seen
            .entry(key)
            .or_insert_with(|| look(Path::new(path)))
            .clone();
        let Some(object) = entry.as_object_mut() else {
            continue;
        };
        match found {
            None => {
                object.insert("on_disk_found".into(), json!(false));
            }
            Some(found) => {
                found_count += 1;
                unreadable += found.hashes.is_none() as u32;
                let unchanged = unchanged(object, spec, &found);
                object.insert("on_disk_found".into(), json!(true));
                object.insert("on_disk_size".into(), json!(found.size));
                object.insert("on_disk_modified".into(), json!(found.modified));
                let hashes = found.hashes.as_ref();
                object.insert("on_disk_md5".into(), json!(hashes.map(|h| &h.md5)));
                object.insert("on_disk_sha1".into(), json!(hashes.map(|h| &h.sha1)));
                object.insert("on_disk_sha256".into(), json!(hashes.map(|h| &h.sha256)));
                object.insert("on_disk_unchanged".into(), json!(unchanged));
            }
        }
    }
    let mut notes = Vec::new();
    if !seen.is_empty() {
        notes.push(format!(
            "{} distinct paths named by the entries were looked up on this machine; a file was \
             found at {}. The on_disk fields describe those files as they are now, which is not \
             necessarily as they were when the entry was recorded",
            seen.len(),
            seen.values().filter(|f| f.is_some()).count(),
        ));
    }
    if unreadable > 0 {
        notes.push(format!(
            "{unreadable} of the {found_count} entries whose file was found could not have it \
             hashed (in use or access denied)"
        ));
    }
    notes
}

/// `C:\...`: a drive letter, a colon and a separator.
fn is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && !path.contains('\t')
}

/// What is at `path` now, or `None` if no file is there.
fn look(path: &Path) -> Option<Found> {
    let metadata = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some(Found {
        size: metadata.len(),
        modified: metadata.modified().ok().map(time::epoch_ms),
        // Found but not readable is still found.
        hashes: hash::hash_file_all(path).ok(),
    })
}

/// Whether what the artifact recorded about the file still holds. `None`
/// when the artifact recorded nothing that can be checked.
fn unchanged(entry: &serde_json::Map<String, Value>, spec: &OnDisk, found: &Found) -> Option<bool> {
    let recorded = |field: Option<&str>| {
        field
            .and_then(|name| entry.get(name))
            .filter(|v| !v.is_null())
    };
    let mut verdict = None;
    let mut check = |same: bool| verdict = Some(verdict.unwrap_or(true) && same);
    if let Some(modified) = recorded(spec.modified).and_then(Value::as_i64) {
        check(found.modified == Some(modified));
    }
    if let Some(size) = recorded(spec.size).and_then(Value::as_u64) {
        check(found.size == size);
    }
    if let (Some(sha1), Some(hashes)) = (recorded(spec.sha1).and_then(Value::as_str), &found.hashes)
    {
        if found.size < HASHED_WHOLE_BELOW {
            check(hashes.sha1.eq_ignore_ascii_case(sha1));
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: OnDisk = OnDisk {
        path: "path",
        modified: Some("last_modified"),
        size: Some("size"),
        sha1: Some("sha1"),
    };

    fn blank(path: &str) -> Value {
        let mut entry = json!({"path": path, "last_modified": null, "size": null, "sha1": null});
        forensickle_parsers::blank_on_disk(entry.as_object_mut().unwrap());
        entry
    }

    #[test]
    fn only_ordinary_drive_paths_are_looked_for() {
        assert!(is_drive_path(r"C:\Windows\System32\cmd.exe"));
        assert!(is_drive_path("d:/tools/x.exe"));
        assert!(!is_drive_path("00000009\t0001\tMicrosoft.Store"));
        assert!(!is_drive_path(r"\\server\share\x.exe"));
        assert!(!is_drive_path(r"SYSVOL\Windows\x.exe"));
        assert!(!is_drive_path(""));
    }

    #[test]
    fn what_was_recorded_is_checked_against_what_is_there() {
        let found = Found {
            size: 3,
            modified: Some(1_000),
            hashes: hash::hash_reader_all(&b"abc"[..]).ok(),
        };
        let entry = |value: Value| value.as_object().unwrap().clone();
        let sha1 = "A9993E364706816ABA3E25717850C26C9CD0D89D";
        // Nothing recorded: nothing to say.
        assert_eq!(unchanged(&entry(json!({})), &SPEC, &found), None);
        assert_eq!(
            unchanged(&entry(json!({"last_modified": 1_000})), &SPEC, &found),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"last_modified": 999})), &SPEC, &found),
            Some(false)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 3, "sha1": sha1})), &SPEC, &found),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 3, "sha1": "00"})), &SPEC, &found),
            Some(false)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 4, "sha1": sha1})), &SPEC, &found),
            Some(false)
        );
        // A recorded hash of a large file covers only its start.
        let large = Found {
            size: 40_000_000,
            ..found.clone()
        };
        assert_eq!(
            unchanged(
                &entry(json!({"size": 40_000_000u64, "sha1": "00"})),
                &SPEC,
                &large
            ),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"sha1": "00"})), &SPEC, &large),
            None
        );
    }

    #[test]
    fn entries_get_what_is_at_their_path_and_each_path_is_read_once() {
        let dir = std::env::temp_dir().join(format!("forensickle-enrich-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("present.exe");
        std::fs::write(&file, b"abc").unwrap();
        let present = file.display().to_string();
        let missing = dir.join("gone.exe").display().to_string();
        if !is_drive_path(&present) {
            // Paths here have no drive letter; the lookup is for Windows.
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        let mut entries = vec![
            blank(&present),
            blank(&missing),
            blank(&present.to_uppercase()),
            blank("a\tb"),
            blank(&format!(r"\\?\{present}")),
        ];
        let notes = apply(&mut entries, &SPEC);
        assert_eq!(entries[4]["on_disk_sha1"], entries[0]["on_disk_sha1"]);
        assert_eq!(entries[0]["on_disk_found"], true);
        assert_eq!(entries[0]["on_disk_size"], 3);
        assert_eq!(
            entries[0]["on_disk_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[0]["on_disk_unchanged"], Value::Null);
        assert_eq!(entries[1]["on_disk_found"], false);
        assert_eq!(entries[1]["on_disk_sha256"], Value::Null);
        assert_eq!(entries[2]["on_disk_md5"], entries[0]["on_disk_md5"]);
        assert_eq!(
            entries[3]["on_disk_found"],
            Value::Null,
            "not a path, not looked for"
        );
        assert!(notes[0].starts_with("2 distinct paths"), "{notes:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
