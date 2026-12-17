//! What is in the Trash: each person's own, the one iCloud Drive keeps
//! for them, and the ones on the volumes attached.
//!
//! `trash_items`: one entry for each thing at the top of a Trash.
//!   trash           the Trash it is in
//!   username        whose Trash it is, where its place says
//!   name, path
//!   item_type       file, folder or symbolic_link
//!   size            a file's size in bytes
//!   contained_files, contained_bytes
//!                   for a folder, the files in it at any depth and
//!                   what they come to; counting stops at a limit, and
//!                   `contained_partial` then says so
//!   created, modified, accessed
//!   changed         when the item's own record last changed, which
//!                   moving it to the Trash does: the nearest there is
//!                   to when it was thrown away
//!
//! The folders are listed and nothing in them is read or kept. Where a
//! thing was before it was thrown away is in `ds_store`, from the
//! Trash's own file.

use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: [&str; 15] = [
    "trash",
    "username",
    "name",
    "path",
    "item_type",
    "size",
    "contained_files",
    "contained_bytes",
    "contained_partial",
    "created",
    "modified",
    "accessed",
    "changed",
    "owner_uid",
    "error",
];

/// The most files counted inside one folder in a Trash.
const MOST: u64 = 200_000;

fn milliseconds(time: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    let since = time.ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(since.as_millis()).ok()
}

#[cfg(unix)]
fn record(found: &std::fs::Metadata) -> (Option<i64>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    let changed = found.ctime() * 1000 + found.ctime_nsec() / 1_000_000;
    (Some(changed), Some(found.uid()))
}

#[cfg(not(unix))]
fn record(_: &std::fs::Metadata) -> (Option<i64>, Option<u32>) {
    (None, None)
}

/// The files under a folder and what they come to, and whether the
/// counting was stopped. Links are not followed.
fn contained(folder: &Path) -> (u64, u64, bool) {
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut waiting = vec![folder.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let Ok(listing) = std::fs::read_dir(&next) else {
            continue;
        };
        for item in listing.flatten() {
            let Ok(found) = item.path().symlink_metadata() else {
                continue;
            };
            if found.is_dir() {
                waiting.push(item.path());
            } else {
                files += 1;
                bytes += found.len();
                if files >= MOST {
                    return (files, bytes, true);
                }
            }
        }
    }
    (files, bytes, false)
}

fn blank(trash: &Path, username: Option<&str>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("trash".into(), json!(trash.to_string_lossy()));
    entry.insert("username".into(), json!(username));
    entry
}

/// An entry for each thing at the top of a Trash. A Trash that is not
/// there gives none; one that cannot be listed gives an entry saying so.
fn list(trash: &Path, username: Option<&str>, entries: &mut Vec<Value>) {
    let listing = match std::fs::read_dir(trash) {
        Ok(listing) => listing,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return,
        Err(why) => {
            let mut entry = blank(trash, username);
            entry.insert(
                "error".into(),
                json!(format!("the Trash could not be listed: {why}")),
            );
            entries.push(Value::Object(entry));
            return;
        }
    };
    let mut items: Vec<PathBuf> = listing.flatten().map(|item| item.path()).collect();
    items.sort();
    for path in items {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        // The Trash's own file of where things were is not a thing in it.
        if name.as_deref() == Some(".DS_Store") {
            continue;
        }
        let mut entry = blank(trash, username);
        entry.insert("name".into(), json!(name));
        entry.insert("path".into(), json!(path.to_string_lossy()));
        match path.symlink_metadata() {
            Ok(found) => {
                let kind = if found.file_type().is_symlink() {
                    "symbolic_link"
                } else if found.is_dir() {
                    "folder"
                } else {
                    "file"
                };
                entry.insert("item_type".into(), json!(kind));
                if kind == "folder" {
                    let (files, bytes, partial) = contained(&path);
                    entry.insert("contained_files".into(), json!(files));
                    entry.insert("contained_bytes".into(), json!(bytes));
                    entry.insert("contained_partial".into(), json!(partial));
                } else {
                    entry.insert("size".into(), json!(found.len()));
                }
                let (changed, owner) = record(&found);
                entry.insert("created".into(), json!(milliseconds(found.created())));
                entry.insert("modified".into(), json!(milliseconds(found.modified())));
                entry.insert("accessed".into(), json!(milliseconds(found.accessed())));
                entry.insert("changed".into(), json!(changed));
                entry.insert("owner_uid".into(), json!(owner));
            }
            Err(why) => {
                entry.insert(
                    "error".into(),
                    json!(format!("it could not be looked at: {why}")),
                );
            }
        }
        entries.push(Value::Object(entry));
    }
}

/// The folders in a folder, in order.
fn folders(parent: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(parent)
        .map(|listing| {
            listing
                .flatten()
                .map(|item| item.path())
                .filter(|path| path.is_dir())
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

pub struct TrashItems;

impl LiveCollector for TrashItems {
    fn artifact_id(&self) -> &'static str {
        "trash_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        let mut homes = folders("/Users");
        homes.push(PathBuf::from("/var/root"));
        for home in homes {
            let name = home
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            if name.as_deref() == Some("Shared") {
                continue;
            }
            list(&home.join(".Trash"), name.as_deref(), &mut entries);
            list(
                &home.join("Library/Mobile Documents/.Trash"),
                name.as_deref(),
                &mut entries,
            );
        }
        // A volume keeps a Trash for each person, named by their number.
        let mut volumes = folders("/Volumes");
        volumes.push(PathBuf::from("/System/Volumes/Data"));
        for volume in volumes {
            for trash in folders(&volume.join(".Trashes").to_string_lossy()) {
                list(&trash, None, &mut entries);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_thing_at_the_top_of_a_trash_is_an_entry() {
        let trash = std::env::temp_dir().join(format!("fs-trash-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&trash);
        std::fs::create_dir_all(trash.join("old project/inner")).unwrap();
        std::fs::write(trash.join("old project/a.txt"), b"12345").unwrap();
        std::fs::write(trash.join("old project/inner/b.txt"), b"123").unwrap();
        std::fs::write(trash.join("notes.txt"), b"ten bytes!").unwrap();
        std::fs::write(trash.join(".DS_Store"), b"x").unwrap();
        let mut entries = Vec::new();
        list(&trash, Some("ada"), &mut entries);
        list(&trash.join("not there"), Some("ada"), &mut entries);
        std::fs::remove_dir_all(&trash).unwrap();
        forensickle_parsers::assert_declared_fields("trash_items", TrashItems.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let file = &entries[0];
        assert_eq!(
            (&file["name"], &file["item_type"], &file["size"]),
            (&json!("notes.txt"), &json!("file"), &json!(10))
        );
        assert_eq!(
            (&file["username"], &file["contained_files"]),
            (&json!("ada"), &Value::Null)
        );
        assert!(
            file["modified"].is_number()
                && Path::new(file["path"].as_str().unwrap()).ends_with("notes.txt")
        );
        #[cfg(unix)]
        assert!(file["changed"].is_number() && file["owner_uid"].is_number());
        let folder = &entries[1];
        assert_eq!(
            (&folder["name"], &folder["item_type"], &folder["size"]),
            (&json!("old project"), &json!("folder"), &Value::Null)
        );
        assert_eq!(
            (
                &folder["contained_files"],
                &folder["contained_bytes"],
                &folder["contained_partial"]
            ),
            (&json!(2), &json!(8), &json!(false))
        );
    }
}
