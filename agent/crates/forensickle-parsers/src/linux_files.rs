//! Two artifacts about Linux's files: what is mounted, and what is in
//! the trash.
//!
//! `mount_info`, by `record`:
//!   mounted     a line of the kernel's table (`/proc/self/mountinfo`)
//!   fstab       a line of `/etc/fstab`: what is mounted at start-up
//!   Fields: line; device (as written, `UUID=...` included);
//!   mount_point; fs_type; options (a list); dump and pass (fstab's last
//!   two); and for what is mounted: mount_id and parent_id; device_number
//!   (`8:2`); root, the folder of the file system that is mounted, which
//!   is not `/` for a folder mounted over another (a bind mount: one over
//!   `/proc/<pid>` hides a process); propagation (`shared:1`); and
//!   fs_options, the file system's own options.
//!
//! `freedesktop_trash`, by `record`:
//!   deleted     a `.trashinfo` file: something put in the trash
//!   untracked   a file in the trash that no `.trashinfo` speaks of
//!   folder_size a line of `directorysizes`, where the size of a folder in
//!               the trash was noted: it can outlast the folder
//!   Fields: trash (the folder); original_path, where it was; trashed_path,
//!   where it is now; time_local and time_text, when it was put there,
//!   which the desktop writes in the machine's own time with no zone;
//!   size and noted_at (folder_size only: bytes, and the time of the
//!   `.trashinfo` then, UTC epoch ms); and the on_disk fields for what is
//!   at trashed_path: not found, it was restored or deleted for good and
//!   its `.trashinfo` left.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, failed, file_name, text_of};
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            "path",
            "name",
            "username",
            "user_sid",
            "file_created",
            "file_modified",
            "file_accessed",
            "file_changed",
            "file_size",
            $($own,)*
            "error",
        ];
    };
}

// ------------------------------------------------------------ mount_info

pub struct LinuxMounts;

fields!(MOUNT_FIELDS: "record", "line", "device", "mount_point", "fs_type", "options", "dump",
    "pass", "mount_id", "parent_id", "device_number", "root", "propagation", "fs_options");

/// A name as these tables write it: a space is `\040`.
fn octal(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'\\')
            .then(|| text.get(at + 1..at + 4))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(byte) => {
                out.push(byte);
                at += 4;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn options(text: Option<&&str>) -> Value {
    json!(text.map(|text| text.split(',').map(octal).collect::<Vec<_>>()))
}

impl Parser for LinuxMounts {
    fn artifact_id(&self) -> &'static str {
        "mount_info"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        MOUNT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = match text_of(source) {
                Ok(text) => text,
                Err(error) => {
                    entries.push(failed(source, MOUNT_FIELDS, error.to_string()));
                    continue;
                }
            };
            let kernel = file_name(&source.original_path) == "mountinfo";
            for (at, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let words: Vec<&str> = line.split_whitespace().collect();
                let word = |at: usize| json!(words.get(at).map(|word| octal(word)));
                let number = |at: usize| json!(words.get(at).and_then(|w| w.parse::<i64>().ok()));
                let mut entry = begin(source, MOUNT_FIELDS);
                let mut put = |field: &str, value: Value| entry.insert(field.into(), value);
                put("line", json!(at + 1));
                if !kernel {
                    put("record", json!("fstab"));
                    put("device", word(0));
                    put("mount_point", word(1));
                    put("fs_type", word(2));
                    put("options", options(words.get(3)));
                    put("dump", number(4));
                    put("pass", number(5));
                    entries.push(Value::Object(entry));
                    continue;
                }
                put("record", json!("mounted"));
                put("mount_id", number(0));
                put("parent_id", number(1));
                put("device_number", word(2));
                put("root", word(3));
                put("mount_point", word(4));
                put("options", options(words.get(5)));
                // Any number of words, then `-`, then the file system.
                match words.iter().skip(6).position(|word| *word == "-") {
                    Some(dash) => {
                        let dash = dash + 6;
                        put("propagation", json!(words[6..dash]));
                        put("fs_type", word(dash + 1));
                        put("device", word(dash + 2));
                        put("fs_options", options(words.get(dash + 3)));
                    }
                    None => {
                        put("error", json!("the line is cut short"));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ----------------------------------------------------- freedesktop_trash

pub struct FreedesktopTrash;

fields!(TRASH_FIELDS: "record", "trash", "original_path", "trashed_path", "time_local",
    "time_text", "size", "noted_at", "on_disk_found", "on_disk_size", "on_disk_modified",
    "on_disk_created", "on_disk_accessed", "on_disk_changed", "on_disk_md5", "on_disk_sha1",
    "on_disk_sha256", "on_disk_unchanged");

/// A path as it is in an address: a space is `%20`.
pub(crate) fn percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The folder a volume's trash is at the top of, which paths in it are
/// written from: `/media/x` for `/media/x/.Trash-1000` and for
/// `/media/x/.Trash/1000`.
fn top_of(trash: &str) -> Option<&str> {
    let (above, last) = trash.rsplit_once('/')?;
    if last.starts_with(".Trash-") {
        return Some(above);
    }
    above.strip_suffix("/.Trash")
}

impl Parser for FreedesktopTrash {
    fn artifact_id(&self) -> &'static str {
        "freedesktop_trash"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        TRASH_FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "trashed_path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                // Anything a person deletes can be here, whatever its size.
                hash_limit: Some(256 * 1024 * 1024),
                size_low_32: false,
            }],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let begin = |source: &SourceFile, record: &str, trash: &str| -> Map<String, Value> {
            let mut entry = begin(source, TRASH_FIELDS);
            entry.insert("record".into(), json!(record));
            entry.insert("trash".into(), json!(trash));
            entry
        };
        for source in sources {
            let path = source.original_path.as_str();
            if let Some(trash) = path.strip_suffix("/directorysizes") {
                let text = match text_of(source) {
                    Ok(text) => text,
                    Err(error) => {
                        entries.push(failed(source, TRASH_FIELDS, error.to_string()));
                        continue;
                    }
                };
                for line in text.lines() {
                    let mut words = line.trim().splitn(3, ' ');
                    let mut number = || words.next().and_then(|word| word.parse::<i64>().ok());
                    let (size, noted) = (number(), number());
                    let Some(name) = words.next() else {
                        continue;
                    };
                    let mut entry = begin(source, "folder_size", trash);
                    entry.insert("size".into(), json!(size));
                    // Seconds by the specification; KDE writes milliseconds.
                    let noted = noted.map(|at| if at < 100_000_000_000 { at * 1000 } else { at });
                    entry.insert("noted_at".into(), json!(noted));
                    entry.insert(
                        "trashed_path".into(),
                        json!(format!("{trash}/files/{}", percent(name))),
                    );
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let Some((trash, name)) = path.rsplit_once("/info/") else {
                let Some((trash, name)) = path.split_once("/files/") else {
                    continue;
                };
                let info = format!("{trash}/info/{name}.trashinfo");
                if !sources.iter().any(|other| other.original_path == info) {
                    let mut entry = begin(source, "untracked", trash);
                    entry.insert("trashed_path".into(), json!(path));
                    entries.push(Value::Object(entry));
                }
                continue;
            };
            let Some(name) = name.strip_suffix(".trashinfo") else {
                continue;
            };
            let text = match text_of(source) {
                Ok(text) => text,
                Err(error) => {
                    entries.push(failed(source, TRASH_FIELDS, error.to_string()));
                    continue;
                }
            };
            let mut entry = begin(source, "deleted", trash);
            entry.insert(
                "trashed_path".into(),
                json!(format!("{trash}/files/{name}")),
            );
            // Of a key given twice the first counts, by the specification.
            let value = |key: &str| {
                text.lines().find_map(|line| {
                    let (name, value) = line.split_once('=')?;
                    (name.trim() == key).then(|| value.trim())
                })
            };
            if let Some(from) = value("Path") {
                let from = percent(from);
                let whole = match top_of(trash) {
                    Some(top) if !from.starts_with('/') => format!("{top}/{from}"),
                    _ => from,
                };
                entry.insert("original_path".into(), json!(whole));
            }
            if let Some(written) = value("DeletionDate") {
                entry.insert("time_text".into(), json!(written));
                entry.insert("time_local".into(), json!(written.replacen('T', " ", 1)));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn what_is_mounted_and_what_is_to_be_are_both_given() {
        let entries = LinuxMounts
            .parse(&[
                source(
                    "/proc/self/mountinfo",
                    "29 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n\
                     40 29 8:2 /srv/em\\040pty /proc/77 rw - ext4 /dev/sda2 rw\n41 29 0:1 / /x rw\n",
                ),
                source(
                    "/etc/fstab",
                    "# made up\nUUID=ab12 / ext4 errors=remount-ro 0 1\n//192.0.2.9/s /mnt/s cifs rw,user=ada\n",
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("mount_info", MOUNT_FIELDS, &entries);
        assert_eq!(entries[0]["device"], "/dev/sda2");
        assert_eq!(entries[0]["propagation"], json!(["shared:1"]));
        assert_eq!(entries[0]["fs_options"], json!(["rw", "errors=remount-ro"]));
        assert_eq!(entries[1]["root"], "/srv/em pty");
        assert_eq!(entries[1]["mount_point"], "/proc/77");
        assert_eq!(entries[1]["parent_id"], 29);
        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[3]["record"], "fstab");
        assert_eq!(entries[3]["pass"], 1);
        assert_eq!(entries[4]["options"], json!(["rw", "user=ada"]));
        assert_eq!(entries[4]["dump"], Value::Null);
    }

    #[test]
    fn what_was_put_in_the_trash_is_given_with_where_it_was() {
        let home = "/home/ada/.local/share/Trash";
        let info =
            "[Trash Info]\nPath=/home/ada/My%20pl%C3%A4n.txt\nDeletionDate=2024-03-01T09:30:00\n";
        let entries = FreedesktopTrash
            .parse(&[
                source(&format!("{home}/info/My plän.txt.trashinfo"), info),
                source(&format!("{home}/files/My plän.txt"), "x"),
                source(&format!("{home}/files/stray"), "x"),
                source(
                    &format!("{home}/directorysizes"),
                    "4096 1700000000 old%20folder\n",
                ),
                source(
                    "/media/ada/stick/.Trash-1000/info/a.trashinfo",
                    "[Trash Info]\nPath=docs/a\nDeletionDate=2024-03-01T09:30:00\n",
                ),
                source(
                    "/media/ada/stick/.Trash/1000/info/b.trashinfo",
                    "[Trash Info]\nPath=b\n",
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("freedesktop_trash", TRASH_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["record"], "deleted");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["original_path"], "/home/ada/My plän.txt");
        assert_eq!(
            entries[0]["trashed_path"],
            format!("{home}/files/My plän.txt")
        );
        assert_eq!(entries[0]["time_local"], "2024-03-01 09:30:00");
        assert_eq!(entries[1]["record"], "untracked");
        assert_eq!(entries[1]["trashed_path"], format!("{home}/files/stray"));
        assert_eq!(entries[2]["noted_at"], 1_700_000_000_000_i64);
        assert_eq!(
            entries[2]["trashed_path"],
            format!("{home}/files/old folder")
        );
        assert_eq!(entries[3]["original_path"], "/media/ada/stick/docs/a");
        assert_eq!(entries[4]["original_path"], "/media/ada/stick/b");
        assert_eq!(entries[4]["time_text"], Value::Null);
    }
}
