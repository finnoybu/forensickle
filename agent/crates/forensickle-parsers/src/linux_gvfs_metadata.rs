//! `gvfs_metadata`: what the desktop itself notes about files, in each
//! person's `~/.local/share/gvfs-metadata`. GNOME's file manager and the
//! programs built on the same library keep small facts there about the
//! files a person handled: a note or an emblem put on a file, where its
//! icon was left, how a folder was sorted, where an editor's cursor was,
//! whether a launcher was marked as trusted to run. A file named there
//! was handled on the desktop, whether or not it still exists.
//!
//! There is a store for each place files are kept (`home` for the
//! person's home folder, `root` for the rest of the machine, and one
//! for each other volume, named for its id or label) and beside each a
//! journal (`home-1a2b3c4d.log`) of the changes made since the store
//! was last written. One entry for each file in a store that has
//! something noted, and one for each change in a journal:
//!   record          `stored` (a file as a store has it) or `journal`
//!                   (one change)
//!   store           which store: `home`, `root`, or a volume's name
//!   tree_path       the file's path within that store
//!   target_path     the file's full path, for `home` (under the home
//!                   folder the store is in) and `root`
//!   timestamp       UTC epoch ms: for a change, when it was made; for
//!                   a stored file, when what is noted last changed,
//!                   where the store gives a time that can be true
//!   action          of a change: `set`, `set_list`, `unset` (one
//!                   thing no longer noted), `copy` (everything noted
//!                   for another file copied to this one, as when a
//!                   file is moved) or `remove` (everything noted for
//!                   the file dropped, as when it is deleted)
//!   key, value      of a change, what was noted and its value: text,
//!                   or a list
//!   source_path     of a copy, the path it was copied from
//!   metadata        of a stored file, everything noted for it, by key
//!   note            what to know of the entry: a time the store gives
//!                   that cannot be true
//!   error           what could not be read
//!
//! A store's times are kept as seconds after a base. The library that
//! writes them has been seen to write the time of the store's top entry
//! wrongly, which pushes the base far into the future and leaves every
//! other file with no more than "at or before the base". A time later
//! than the store's own file was written is therefore not given. The
//! journal's times are whole and are not touched by this.

use std::collections::HashSet;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "record",
    "store",
    "tree_path",
    "target_path",
    "timestamp",
    "action",
    "key",
    "value",
    "source_path",
    "metadata",
    "note",
    "error",
];

const TREE_MAGIC: &[u8] = b"\xda\x1ameta";
const JOURNAL_MAGIC: &[u8] = b"\xda\x1ajour";
/// The first second of 2000 and of 2100: a time outside them is not one.
const EARLIEST: i64 = 946_684_800;
const LATEST: i64 = 4_102_444_800;
/// More files than a store can hold a sensible record of: a store that
/// claims more is damaged.
const MOST_FILES: usize = 2_000_000;

pub struct GvfsMetadata;

impl Parser for GvfsMetadata {
    fn artifact_id(&self) -> &'static str {
        "gvfs_metadata"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let data = bytes_of(source)?;
            if data.starts_with(TREE_MAGIC) {
                tree(source, &data, &mut entries);
            } else if data.starts_with(JOURNAL_MAGIC) {
                journal(source, &data, &mut entries);
            } else {
                entries.push(failed(
                    source,
                    FIELDS,
                    "the file is neither a metadata store nor the journal of one",
                ));
            }
        }
        Ok(entries)
    }
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn be64(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// The text at an offset, up to the zero byte that ends it, and where
/// the next thing after it starts.
fn text_at(data: &[u8], at: usize) -> Option<(String, usize)> {
    let rest = data.get(at..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some((
        String::from_utf8_lossy(&rest[..end]).into_owned(),
        at + end + 1,
    ))
}

/// A list of texts at an offset: how many, then where each is.
fn list_at(data: &[u8], at: usize) -> Option<Vec<String>> {
    let count = be32(data, at)? as usize;
    if count > data.len() / 4 {
        return None;
    }
    (0..count)
        .map(|index| {
            let offset = be32(data, at + 4 + index * 4)? as usize;
            Some(text_at(data, offset)?.0)
        })
        .collect()
}

/// Which store a file is, or is the journal of: `home-1a2b3c4d.log` is
/// the journal of `home`.
fn store_of(path: &str) -> &str {
    let name = file_name(path);
    match name
        .strip_suffix(".log")
        .and_then(|stem| stem.rsplit_once('-'))
    {
        Some((store, tag)) if !store.is_empty() && tag.len() == 8 => store,
        _ => name,
    }
}

/// A path within a store, as a path on the machine, where the store
/// says which folder it is of.
fn target_of(source: &SourceFile, store: &str, tree_path: &str) -> Option<String> {
    match store {
        "root" => Some(tree_path.to_string()),
        "home" => {
            let (home, _) = source
                .original_path
                .split_once("/.local/share/gvfs-metadata/")?;
            Some(if tree_path == "/" {
                home.to_string()
            } else {
                format!("{home}{tree_path}")
            })
        }
        _ => None,
    }
}

fn new_entry(source: &SourceFile, record: &str, tree_path: &str) -> Map<String, Value> {
    let store = store_of(&source.original_path);
    let mut entry = begin(source, FIELDS);
    entry.insert("record".into(), json!(record));
    entry.insert("store".into(), json!(store));
    entry.insert("tree_path".into(), json!(tree_path));
    entry.insert(
        "target_path".into(),
        json!(target_of(source, store, tree_path)),
    );
    entry
}

/// A store: every file in it that has something noted.
fn tree(source: &SourceFile, data: &[u8], entries: &mut Vec<Value>) {
    let (Some(root), Some(attributes), Some(base)) =
        (be32(data, 16), be32(data, 20), be64(data, 24))
    else {
        entries.push(failed(
            source,
            FIELDS,
            "the store ends before its header does",
        ));
        return;
    };
    let Some(names) = list_at(data, attributes as usize) else {
        entries.push(failed(
            source,
            FIELDS,
            "the store's list of keys could not be read",
        ));
        return;
    };
    // A time later than the store itself was written cannot be true.
    let latest = source
        .modified
        .map_or(LATEST, |written| written / 1000 + 86_400);
    let mut seen = HashSet::new();
    let mut cut_short = false;
    let mut waiting = vec![(root as usize, "/".to_string(), 0usize)];
    while let Some((at, path, depth)) = waiting.pop() {
        if !seen.insert(at) || depth > 255 || seen.len() > MOST_FILES {
            continue;
        }
        let (Some(children), Some(metadata), Some(changed)) =
            (be32(data, at + 4), be32(data, at + 8), be32(data, at + 12))
        else {
            cut_short = true;
            continue;
        };
        let mut noted = Map::new();
        let keys = be32(data, metadata as usize)
            .filter(|_| metadata >= 32)
            .unwrap_or(0) as usize;
        for index in 0..keys.min(data.len() / 8) {
            let pair = metadata as usize + 4 + index * 8;
            let (Some(key), Some(value)) = (be32(data, pair), be32(data, pair + 4)) else {
                cut_short = true;
                break;
            };
            let name = names
                .get((key & 0x7fff_ffff) as usize)
                .cloned()
                .unwrap_or_else(|| format!("key {}", key & 0x7fff_ffff));
            let read = if key & 0x8000_0000 != 0 {
                list_at(data, value as usize).map(|list| json!(list))
            } else {
                text_at(data, value as usize).map(|(text, _)| json!(text))
            };
            match read {
                Some(value) => {
                    noted.insert(name, value);
                }
                None => cut_short = true,
            }
        }
        if !noted.is_empty() {
            let mut entry = new_entry(source, "stored", &path);
            entry.insert("metadata".into(), Value::Object(noted));
            if changed != 0 {
                let seconds = (base as i64).wrapping_add(i64::from(changed));
                if (EARLIEST..=latest).contains(&seconds) {
                    entry.insert("timestamp".into(), json!(seconds * 1000));
                } else {
                    entry.insert(
                        "note".into(),
                        json!("the store's time for this file cannot be true and is not given"),
                    );
                }
            }
            entries.push(Value::Object(entry));
        }
        let count = be32(data, children as usize)
            .filter(|_| children >= 32)
            .unwrap_or(0) as usize;
        // Put on last first, so the files come out in the store's order.
        for index in (0..count.min(data.len() / 16)).rev() {
            let child = children as usize + 4 + index * 16;
            let name = be32(data, child).and_then(|offset| text_at(data, offset as usize));
            let Some((name, _)) = name else {
                cut_short = true;
                continue;
            };
            let below = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            waiting.push((child, below, depth + 1));
        }
    }
    if cut_short {
        entries.push(failed(
            source,
            FIELDS,
            "part of the store could not be read: it points outside itself",
        ));
    }
}

/// A journal: every change in it.
fn journal(source: &SourceFile, data: &[u8], entries: &mut Vec<Value>) {
    let Some(count) = be32(data, 16) else {
        entries.push(failed(
            source,
            FIELDS,
            "the journal ends before its header does",
        ));
        return;
    };
    let mut at = 20usize;
    for _ in 0..count {
        let size = be32(data, at).unwrap_or(0) as usize;
        let end = at.saturating_add(size);
        // The size is written at both ends of a change, and a change is
        // never smaller than its time, its kind and one path.
        if size < 24 || end > data.len() || be32(data, end - 4) != Some(size as u32) {
            entries.push(failed(
                source,
                FIELDS,
                format!("the journal could not be read past byte {at}"),
            ));
            return;
        }
        entries.push(change(source, &data[..end - 4], at));
        at = end;
    }
}

/// One change of a journal, which starts at `at` and ends where `data`
/// does.
fn change(source: &SourceFile, data: &[u8], at: usize) -> Value {
    let seconds = be64(data, at + 8).unwrap_or(0) as i64;
    let kind = data.get(at + 16).copied().unwrap_or(u8::MAX);
    let Some((path, mut next)) = text_at(data, at + 17) else {
        return failed(
            source,
            FIELDS,
            format!("the change at byte {at} has no path"),
        );
    };
    let mut entry = new_entry(source, "journal", &path);
    if (EARLIEST..=LATEST).contains(&seconds) {
        entry.insert("timestamp".into(), json!(seconds * 1000));
    }
    let mut key = |entry: &mut Map<String, Value>| -> Option<()> {
        let (key, after) = text_at(data, next)?;
        entry.insert("key".into(), json!(key));
        next = after;
        Some(())
    };
    let read = match kind {
        0 => {
            entry.insert("action".into(), json!("set"));
            key(&mut entry).and_then(|()| {
                let (value, _) = text_at(data, next)?;
                entry.insert("value".into(), json!(value));
                Some(())
            })
        }
        1 => {
            entry.insert("action".into(), json!("set_list"));
            key(&mut entry).and_then(|()| {
                // The list starts on the next multiple of four bytes.
                let mut from = next.next_multiple_of(4);
                let count = be32(data, from)? as usize;
                from += 4;
                let mut list = Vec::new();
                for _ in 0..count.min(data.len()) {
                    let (text, after) = text_at(data, from)?;
                    list.push(text);
                    from = after;
                }
                entry.insert("value".into(), json!(list));
                Some(())
            })
        }
        2 => {
            entry.insert("action".into(), json!("unset"));
            key(&mut entry)
        }
        3 => {
            entry.insert("action".into(), json!("copy"));
            text_at(data, next).map(|(from, _)| {
                entry.insert("source_path".into(), json!(from));
            })
        }
        4 => {
            entry.insert("action".into(), json!("remove"));
            Some(())
        }
        other => {
            entry.insert(
                "error".into(),
                json!(format!("a change of a kind not known here: {other}")),
            );
            Some(())
        }
    };
    if read.is_none() {
        entry.insert(
            "error".into(),
            json!("the change ends before what it says it holds"),
        );
    }
    Value::Object(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Out(Vec<u8>);

    impl Out {
        fn u32(&mut self, value: u32) -> &mut Self {
            self.0.extend(value.to_be_bytes());
            self
        }
        fn u64(&mut self, value: u64) -> &mut Self {
            self.0.extend(value.to_be_bytes());
            self
        }
        fn text(&mut self, text: &str) -> &mut Self {
            self.0.extend(text.as_bytes());
            self.0.push(0);
            self
        }
        fn pad(&mut self) -> &mut Self {
            while self.0.len() % 4 != 0 {
                self.0.push(0);
            }
            self
        }
    }

    /// A store of a top folder and one file in it, both with something
    /// noted. The top folder's time is written as the library has been
    /// seen to write it: not one that can be true.
    fn store() -> Vec<u8> {
        let mut out = Out::default();
        out.0.extend(TREE_MAGIC);
        out.0.extend([1, 0]);
        out.u32(0).u32(0x1a2b_3c4d).u32(64).u32(32);
        out.u64(1_772_615_000);
        // The keys, at 32.
        out.u32(2).u32(44).u32(55);
        out.text("annotation").text("emblems").pad();
        assert_eq!(out.0.len(), 64);
        // The top folder, at 64, and its name.
        out.u32(80).u32(84).u32(116).u32(0xffff_ff00);
        out.text("/").pad();
        // What is in it, at 84: one file, and its name.
        out.u32(1).u32(104).u32(128).u32(132).u32(411);
        out.text("notes.txt").pad();
        assert_eq!(out.0.len(), 116);
        // Noted for the top folder, at 116.
        out.u32(1).u32(0).u32(152);
        // In the file, at 128: nothing. Noted for it, at 132.
        out.u32(0);
        out.u32(2).u32(0).u32(152).u32(0x8000_0001).u32(160);
        assert_eq!(out.0.len(), 152);
        out.text("a note").pad();
        out.u32(2).u32(172).u32(182);
        assert_eq!(out.0.len(), 172);
        out.text("important").text("urgent");
        out.0
    }

    fn change_bytes(out: &mut Out, kind: u8, seconds: u64, path: &str, rest: &dyn Fn(&mut Out)) {
        let start = out.0.len();
        out.u32(0).u32(0).u64(seconds);
        out.0.push(kind);
        out.text(path);
        rest(out);
        out.pad();
        let size = (out.0.len() + 4 - start) as u32;
        out.u32(size);
        out.0[start..start + 4].copy_from_slice(&size.to_be_bytes());
    }

    fn changes() -> Vec<u8> {
        let mut out = Out::default();
        out.0.extend(JOURNAL_MAGIC);
        out.0.extend([1, 0]);
        out.u32(0x1a2b_3c4d).u32(32_768).u32(5);
        change_bytes(&mut out, 0, 1_772_615_411, "/Documents/todo.txt", &|out| {
            out.text("annotation").text("second note");
        });
        change_bytes(&mut out, 1, 1_772_615_412, "/Documents/todo.txt", &|out| {
            out.text("emblems").pad().u32(2).text("new").text("urgent");
        });
        change_bytes(&mut out, 2, 1_772_615_413, "/Documents/plan.md", &|out| {
            out.text("emblems");
        });
        change_bytes(&mut out, 3, 1_772_615_414, "/Documents/moved.txt", &|out| {
            out.text("/Documents/todo.txt");
        });
        change_bytes(&mut out, 4, 1_772_615_415, "/Documents/todo.txt", &|_| {});
        out.0.resize(32_768, 0);
        out.0
    }

    fn read(path: &str, bytes: Vec<u8>) -> Vec<Value> {
        GvfsMetadata
            .parse(&[SourceFile::from_bytes(path, bytes)])
            .unwrap()
    }

    #[test]
    fn the_files_of_a_store_with_what_is_noted() {
        let entries = read("/home/ada/.local/share/gvfs-metadata/home", store());
        assert_eq!(entries.len(), 2);
        let top = &entries[0];
        assert_eq!(top["record"], "stored");
        assert_eq!(top["store"], "home");
        assert_eq!(top["tree_path"], "/");
        assert_eq!(top["target_path"], "/home/ada");
        assert_eq!(top["metadata"], json!({"annotation": "a note"}));
        assert_eq!(top["timestamp"], Value::Null);
        assert!(top["note"].as_str().unwrap().contains("cannot be true"));
        let file = &entries[1];
        assert_eq!(file["tree_path"], "/notes.txt");
        assert_eq!(file["target_path"], "/home/ada/notes.txt");
        assert_eq!(
            file["metadata"],
            json!({"annotation": "a note", "emblems": ["important", "urgent"]})
        );
        assert_eq!(file["timestamp"], 1_772_615_411_000_i64);
        assert_eq!(file["note"], Value::Null);
        // Another volume's store says nothing of where that volume is.
        let volume = read("/home/ada/.local/share/gvfs-metadata/uuid-1a2b", store());
        assert_eq!(volume[1]["store"], "uuid-1a2b");
        assert_eq!(volume[1]["target_path"], Value::Null);
        let rest = read("/home/ada/.local/share/gvfs-metadata/root", store());
        assert_eq!(rest[1]["target_path"], "/notes.txt");
    }

    #[test]
    fn a_time_after_the_store_was_written_is_not_given() {
        let mut source =
            SourceFile::from_bytes("/home/ada/.local/share/gvfs-metadata/home", store());
        source.modified = Some(1_772_000_000_000);
        let entries = GvfsMetadata.parse(&[source]).unwrap();
        assert_eq!(entries[1]["timestamp"], Value::Null);
        assert!(entries[1]["note"].as_str().is_some());
    }

    #[test]
    fn each_change_of_a_journal() {
        let entries = read(
            "/home/ada/.local/share/gvfs-metadata/home-1a2b3c4d.log",
            changes(),
        );
        assert_eq!(entries.len(), 5);
        let set = &entries[0];
        assert_eq!(set["record"], "journal");
        assert_eq!(set["store"], "home");
        assert_eq!(set["action"], "set");
        assert_eq!(set["tree_path"], "/Documents/todo.txt");
        assert_eq!(set["target_path"], "/home/ada/Documents/todo.txt");
        assert_eq!(set["key"], "annotation");
        assert_eq!(set["value"], "second note");
        assert_eq!(set["timestamp"], 1_772_615_411_000_i64);
        assert_eq!(entries[1]["action"], "set_list");
        assert_eq!(entries[1]["value"], json!(["new", "urgent"]));
        assert_eq!(entries[2]["action"], "unset");
        assert_eq!(entries[2]["key"], "emblems");
        assert_eq!(entries[2]["value"], Value::Null);
        assert_eq!(entries[3]["action"], "copy");
        assert_eq!(entries[3]["source_path"], "/Documents/todo.txt");
        assert_eq!(entries[4]["action"], "remove");
        assert!(entries.iter().all(|entry| entry["error"].is_null()));
    }

    #[test]
    fn what_is_damaged_says_so() {
        let mut cut = changes();
        cut.truncate(60);
        let entries = read(
            "/home/ada/.local/share/gvfs-metadata/home-1a2b3c4d.log",
            cut,
        );
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("past byte 20"));
        let mut short = store();
        short.truncate(150);
        let entries = read("/home/ada/.local/share/gvfs-metadata/home", short);
        assert!(entries.last().unwrap()["error"]
            .as_str()
            .unwrap()
            .contains("points outside itself"));
        let other = read(
            "/home/ada/.local/share/gvfs-metadata/home",
            b"other".to_vec(),
        );
        assert!(other[0]["error"].as_str().unwrap().contains("neither"));
    }
}
