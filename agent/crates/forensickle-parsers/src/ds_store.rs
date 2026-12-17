//! `.DS_Store`: what the Finder remembers of a folder it has shown.
//!
//! The Finder writes one into a folder when it has something to keep:
//! where an icon was put, how the window was set, a comment. Each thing
//! it keeps is a record under the name of a file or folder in that
//! folder, so the file is also a list of names that were there. A record
//! is not removed when its file is: a name here with nothing on disk is a
//! file that was in the folder once. The Trash's own `.DS_Store` gives,
//! for each thing in the Trash, the folder it was put there from and the
//! name it had.
//!
//! The file is an allocator of blocks with a tree in it:
//!
//!   four bytes (1), then `Bud1`, the place and size of the allocator's
//!   own block (the place twice), all big-endian. Every place in the file
//!   is counted from after those first four bytes.
//!   The allocator's block: how many blocks there are, four bytes, the
//!   address of each (the place in all but the low five bits, and in
//!   those the size as a power of two), padded to a multiple of 256
//!   addresses; then a short table of names for blocks, of which `DSDB`
//!   is the tree's.
//!   The tree's block: the root node's block, the levels, the records,
//!   the nodes, and the page size.
//!   A node: the block of its last child (0 for a leaf), a count, and
//!   that many records, each after the block of the child before it
//!   where the node is not a leaf.
//!   A record: the name (a count and UTF-16), four letters saying what is
//!   kept, four saying its kind (`long`, `shor`, `bool`, `blob`, `type`,
//!   `ustr`, `comp`, `dutc`), and the value.
//!
//! One entry for each name in each file. Entry fields:
//!   source, username   the file, and whose folder it is in
//!   file_modified      when the file was last written, UTC epoch ms
//!   folder             the folder the file is in, which is the folder it
//!                      is about
//!   name               the file or folder the records are for; `.` is
//!                      the folder itself
//!   path               `folder` and `name` together
//!   records            the four letters of each record kept for the name
//!   icon_x, icon_y     where its icon stood in the window (`Iloc`)
//!   original_folder, original_name
//!                      for a thing in the Trash, the folder it was put
//!                      there from and its name then (`ptbL`, `ptbN`)
//!   original_path      those two together, from the top of the volume
//!   comment            its Finder comment (`cmmt`)
//!   logical_size, physical_size
//!                      a folder's size as the Finder last worked it out
//!                      (`lg1S` or `logS`, `ph1S` or `phyS`)
//!   modified           a folder's modified time as the Finder last saw
//!                      it (`moDD` or `modD`), UTC epoch ms
//!   view_style         how the folder was shown: `icon`, `list`,
//!                      `column`, `gallery` (`vstl`)
//!   expanded           whether a folder was opened out in a list (`dscl`)
//!   has_window_settings
//!                      whether a window's place and size are kept for
//!                      it (`bwsp`): the folder was opened in a window of
//!                      its own
//!   on_disk_...        what is at `path` now, looked up on the endpoint
//!   error              why a file could not be read
//!
//! Records the Finder has dropped can linger in blocks the allocator has
//! freed. Those are not read: only the tree is.

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{bytes_of, USER_FILE_HASH_LIMIT};
use crate::plist::mac_time;
use crate::psreadline::username_from_path;
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct DsStore;

const OWN: [&str; 20] = [
    "source",
    "username",
    "file_modified",
    "folder",
    "name",
    "path",
    "records",
    "icon_x",
    "icon_y",
    "original_folder",
    "original_name",
    "original_path",
    "comment",
    "logical_size",
    "physical_size",
    "modified",
    "view_style",
    "expanded",
    "has_window_settings",
    "error",
];
const COUNT: usize = OWN.len() + crate::ON_DISK_FIELDS.len();

const FIELDS: [&str; COUNT] = {
    let mut fields = [""; COUNT];
    let mut at = 0;
    while at < OWN.len() {
        fields[at] = OWN[at];
        at += 1;
    }
    let mut index = 0;
    while index < crate::ON_DISK_FIELDS.len() {
        fields[at] = crate::ON_DISK_FIELDS[index];
        at += 1;
        index += 1;
    }
    fields
};

/// The most nodes a tree is followed through, and the deepest it is
/// followed: more is a file that loops.
const MOST_NODES: usize = 100_000;
const DEEPEST: usize = 16;

/// One value of a record.
#[derive(Debug, Clone, PartialEq)]
enum Kept {
    Number(u64),
    Flag(bool),
    Bytes(Vec<u8>),
    Text(String),
}

struct Record {
    name: String,
    code: String,
    value: Kept,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?) as usize)
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The record at a place in a node, and the place after it.
fn record(node: &[u8], at: usize) -> Option<(Record, usize)> {
    let length = u32_at(node, at)?.checked_mul(2)?;
    let mut at = at.checked_add(4)?;
    let name = utf16(node.get(at..at.checked_add(length)?)?);
    at += length;
    let code = String::from_utf8_lossy(node.get(at..at + 4)?).into_owned();
    let kind = node.get(at + 4..at + 8)?;
    at += 8;
    let sized = |at: usize, unit: usize| {
        let length = u32_at(node, at)?.checked_mul(unit)?;
        let start = at.checked_add(4)?;
        Some((node.get(start..start.checked_add(length)?)?, start + length))
    };
    let (value, after) = match kind {
        b"long" | b"shor" => (Kept::Number(u32_at(node, at)? as u64), at + 4),
        b"bool" => (Kept::Flag(*node.get(at)? != 0), at + 1),
        b"blob" | b"book" => {
            let (bytes, after) = sized(at, 1)?;
            (Kept::Bytes(bytes.to_vec()), after)
        }
        b"type" => (Kept::Bytes(node.get(at..at + 4)?.to_vec()), at + 4),
        b"ustr" => {
            let (bytes, after) = sized(at, 2)?;
            (Kept::Text(utf16(bytes)), after)
        }
        b"comp" | b"dutc" => {
            let raw = node.get(at..at + 8)?;
            (
                Kept::Number(u64::from_be_bytes(raw.try_into().ok()?)),
                at + 8,
            )
        }
        // A kind not known has a size not known, and nothing after it in
        // the node can be found.
        _ => return None,
    };
    Some((Record { name, code, value }, after))
}

/// The records of a file, in the order of the tree.
fn records(bytes: &[u8]) -> Result<Vec<Record>, String> {
    if bytes.get(..8) != Some(b"\x00\x00\x00\x01Bud1") {
        return Err("not a .DS_Store file".into());
    }
    let cut = || "the file is cut short".to_string();
    // Every place is counted from after the first four bytes.
    let file = &bytes[4..];
    let place = u32_at(file, 4).ok_or_else(cut)?;
    let size = u32_at(file, 8).ok_or_else(cut)?;
    let end = place.checked_add(size).ok_or_else(cut)?;
    let allocator = file.get(place..end).ok_or_else(cut)?;
    let count = u32_at(allocator, 0).ok_or_else(cut)?;
    if count > allocator.len() / 4 {
        return Err("the file says it has more blocks than it could hold".into());
    }
    let block = |number: usize| -> Option<&[u8]> {
        if number >= count {
            return None;
        }
        let address = u32_at(allocator, 8 + number * 4)?;
        let start = address & !0x1f;
        let size = 1usize.checked_shl((address & 0x1f) as u32)?;
        // A block that runs past the end is read as far as there is.
        let end = start.checked_add(size)?.min(file.len());
        file.get(start..end)
    };
    // The names of blocks follow the addresses, which are padded to a
    // multiple of 256 of them.
    let mut at = 8 + count.div_ceil(256).max(1) * 256 * 4;
    let names = u32_at(allocator, at).ok_or_else(cut)?;
    at += 4;
    let mut tree = None;
    for _ in 0..names.min(64) {
        let length = *allocator.get(at).ok_or_else(cut)? as usize;
        let name = allocator.get(at + 1..at + 1 + length).ok_or_else(cut)?;
        let number = u32_at(allocator, at + 1 + length).ok_or_else(cut)?;
        if name == b"DSDB" {
            tree = Some(number);
        }
        at += 5 + length;
    }
    let tree = tree.ok_or("the file has no tree of records")?;
    let root = u32_at(block(tree).ok_or_else(cut)?, 0).ok_or_else(cut)?;

    let mut out = Vec::new();
    let mut seen = 0usize;
    // Nodes still to read, each with how deep it is; read in the order
    // of the tree by going down before going on.
    fn walk<'a>(
        number: usize,
        depth: usize,
        block: &dyn Fn(usize) -> Option<&'a [u8]>,
        seen: &mut usize,
        out: &mut Vec<Record>,
    ) -> Result<(), String> {
        *seen += 1;
        if depth > DEEPEST || *seen > MOST_NODES {
            return Err("the tree of records does not end".into());
        }
        let node = block(number).ok_or("a node of the tree is not in the file")?;
        let last = u32_at(node, 0).ok_or("a node of the tree is cut short")?;
        let count = u32_at(node, 4).ok_or("a node of the tree is cut short")?;
        let mut at = 8;
        for _ in 0..count {
            if last != 0 {
                let child = u32_at(node, at).ok_or("a node of the tree is cut short")?;
                at += 4;
                walk(child, depth + 1, block, seen, out)?;
            }
            let (read, after) = record(node, at).ok_or("a record of the tree could not be read")?;
            out.push(read);
            at = after;
        }
        if last != 0 {
            walk(last, depth + 1, block, seen, out)?;
        }
        Ok(())
    }
    let walked = walk(root, 0, &block, &mut seen, &mut out);
    match walked {
        Ok(()) => Ok(out),
        // What was read before the damage is kept by the caller.
        Err(why) if out.is_empty() => Err(why),
        Err(why) => {
            out.push(Record {
                name: String::new(),
                code: "!err".into(),
                value: Kept::Text(why),
            });
            Ok(out)
        }
    }
}

/// A time the Finder keeps in a record: as a count of 1/65536 seconds
/// since 1904, or as the eight bytes of a count of seconds since 2001.
fn finder_time(value: &Kept) -> Option<i64> {
    match value {
        Kept::Number(count) => {
            let seconds = (*count / 65_536) as i64 - 2_082_844_800;
            (seconds > 0).then_some(seconds * 1000)
        }
        Kept::Bytes(bytes) => {
            let raw: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
            let seconds = f64::from_le_bytes(raw);
            (seconds != 0.0).then(|| mac_time(seconds)).flatten()
        }
        _ => None,
    }
}

fn joined(folder: &str, name: &str) -> String {
    if name == "." || name.is_empty() {
        folder.to_string()
    } else if folder.ends_with('/') {
        format!("{folder}{name}")
    } else {
        format!("{folder}/{name}")
    }
}

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in OWN {
        entry.insert(field.to_string(), Value::Null);
    }
    blank_on_disk(&mut entry);
    let path = source.original_path.replace('\\', "/");
    let folder = match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((folder, _)) => folder,
        None => "",
    };
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("folder".into(), json!(folder));
    entry
}

fn entries_of(source: &SourceFile, read: Vec<Record>, entries: &mut Vec<Value>) {
    // The tree keeps a name's records together; a map keeps them so
    // whatever order a damaged file gives them in.
    let mut names: Vec<String> = Vec::new();
    let mut by_name: BTreeMap<String, Vec<Record>> = BTreeMap::new();
    let mut damage = None;
    for record in read {
        if record.code == "!err" {
            if let Kept::Text(why) = record.value {
                damage = Some(why);
            }
            continue;
        }
        if !by_name.contains_key(&record.name) {
            names.push(record.name.clone());
        }
        by_name.entry(record.name.clone()).or_default().push(record);
    }
    for name in names {
        let kept = &by_name[&name];
        let mut entry = begin(source);
        let folder = entry["folder"].as_str().unwrap_or_default().to_string();
        entry.insert("path".into(), json!(joined(&folder, &name)));
        entry.insert("name".into(), json!(name));
        entry.insert(
            "records".into(),
            json!(kept.iter().map(|r| r.code.as_str()).collect::<Vec<_>>()),
        );
        let mut from: (Option<String>, Option<String>) = (None, None);
        for record in kept {
            let number = || match &record.value {
                Kept::Number(number) => Some(*number),
                _ => None,
            };
            let text = || match &record.value {
                Kept::Text(text) => Some(text.clone()),
                _ => None,
            };
            match record.code.as_str() {
                "Iloc" => {
                    if let Kept::Bytes(bytes) = &record.value {
                        let place = |at: usize| u32_at(bytes, at).map(|n| n as u32 as i32);
                        entry.insert("icon_x".into(), json!(place(0)));
                        entry.insert("icon_y".into(), json!(place(4)));
                    }
                }
                "ptbL" => from.0 = text(),
                "ptbN" => from.1 = text(),
                "cmmt" => {
                    entry.insert("comment".into(), json!(text()));
                }
                "lg1S" | "logS" => {
                    entry.insert("logical_size".into(), json!(number()));
                }
                "ph1S" | "phyS" => {
                    entry.insert("physical_size".into(), json!(number()));
                }
                "moDD" | "modD" => {
                    entry.insert("modified".into(), json!(finder_time(&record.value)));
                }
                "vstl" => {
                    if let Kept::Bytes(bytes) = &record.value {
                        let style = match bytes.as_slice() {
                            b"icnv" => "icon".to_string(),
                            b"Nlsv" => "list".to_string(),
                            b"clmv" => "column".to_string(),
                            b"glyv" | b"Flwv" => "gallery".to_string(),
                            other => String::from_utf8_lossy(other).into_owned(),
                        };
                        entry.insert("view_style".into(), json!(style));
                    }
                }
                "dscl" => {
                    if let Kept::Flag(open) = record.value {
                        entry.insert("expanded".into(), json!(open));
                    }
                }
                "bwsp" => {
                    entry.insert("has_window_settings".into(), json!(true));
                }
                _ => {}
            }
        }
        if from.0.is_some() || from.1.is_some() {
            // The folder is written from the top of the volume, with a
            // stroke after it and none before.
            let folder = from.0.clone().unwrap_or_default();
            let whole = format!(
                "/{}/{}",
                folder.trim_matches('/'),
                from.1.as_deref().unwrap_or(&name)
            );
            entry.insert("original_path".into(), json!(whole.replace("//", "/")));
            entry.insert("original_folder".into(), json!(from.0));
            entry.insert("original_name".into(), json!(from.1));
        }
        entries.push(Value::Object(entry));
    }
    if let Some(why) = damage {
        let mut entry = begin(source);
        entry.insert("error".into(), json!(why));
        entries.push(Value::Object(entry));
    }
}

impl Parser for DsStore {
    fn artifact_id(&self) -> &'static str {
        "ds_store"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = bytes_of(source)?;
            match records(&bytes) {
                Ok(read) => entries_of(source, read, &mut entries),
                Err(why) => {
                    let mut entry = begin(source);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                // Any file a person keeps can be named here, whatever its
                // size.
                hash_limit: Some(USER_FILE_HASH_LIMIT),
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    /// A value of a record, for a test.
    enum V<'a> {
        Long(u32),
        Flag(bool),
        Blob(&'a [u8]),
        Kind(&'a [u8; 4]),
        Text(&'a str),
        Comp(u64),
        Time(u64),
    }

    fn be16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn one(name: &str, code: &str, value: &V<'_>) -> Vec<u8> {
        let mut out = (name.encode_utf16().count() as u32).to_be_bytes().to_vec();
        out.extend(be16(name));
        out.extend(code.bytes());
        match value {
            V::Long(number) => {
                out.extend(b"long");
                out.extend(number.to_be_bytes());
            }
            V::Flag(flag) => {
                out.extend(b"bool");
                out.push(u8::from(*flag));
            }
            V::Blob(bytes) => {
                out.extend(b"blob");
                out.extend((bytes.len() as u32).to_be_bytes());
                out.extend(*bytes);
            }
            V::Kind(letters) => {
                out.extend(b"type");
                out.extend(*letters);
            }
            V::Text(text) => {
                out.extend(b"ustr");
                out.extend((text.encode_utf16().count() as u32).to_be_bytes());
                out.extend(be16(text));
            }
            V::Comp(number) => {
                out.extend(b"comp");
                out.extend(number.to_be_bytes());
            }
            V::Time(number) => {
                out.extend(b"dutc");
                out.extend(number.to_be_bytes());
            }
        }
        out
    }

    /// A file whose tree is a root with two leaves under it, the records
    /// shared out among the three as a tree shares them.
    fn file(records: &[(&str, &str, V<'_>)]) -> Vec<u8> {
        let made: Vec<Vec<u8>> = records
            .iter()
            .map(|(name, code, value)| one(name, code, value))
            .collect();
        let middle = made.len() / 2;
        let leaf = |records: &[Vec<u8>]| {
            let mut node = 0u32.to_be_bytes().to_vec();
            node.extend((records.len() as u32).to_be_bytes());
            node.extend(records.concat());
            node
        };
        // Blocks: 0 the allocator's, 1 the tree's, 2 the root, 3 and 4
        // the leaves. Each is given 4096 bytes, at 4096 times its number
        // and one more: the first 4096 are the header's.
        let mut root = 4u32.to_be_bytes().to_vec();
        root.extend(1u32.to_be_bytes());
        root.extend(3u32.to_be_bytes());
        root.extend(&made[middle]);
        let mut tree = 2u32.to_be_bytes().to_vec();
        for number in [1u32, made.len() as u32, 3, 0x1000] {
            tree.extend(number.to_be_bytes());
        }
        let address = |number: u32| ((number + 1) * 4096) | 12;
        let mut allocator = 5u32.to_be_bytes().to_vec();
        allocator.extend(0u32.to_be_bytes());
        for number in 0..256u32 {
            let value = if number < 5 { address(number) } else { 0 };
            allocator.extend(value.to_be_bytes());
        }
        allocator.extend(1u32.to_be_bytes());
        allocator.push(4);
        allocator.extend(b"DSDB");
        allocator.extend(1u32.to_be_bytes());
        let blocks = [
            allocator.clone(),
            tree,
            root,
            leaf(&made[..middle]),
            leaf(&made[middle + 1..]),
        ];
        let mut out = vec![0, 0, 0, 1];
        out.extend(b"Bud1");
        out.extend(4096u32.to_be_bytes());
        out.extend((allocator.len() as u32).to_be_bytes());
        out.extend(4096u32.to_be_bytes());
        out.resize(4 + 4096, 0);
        for block in blocks {
            let mut block = block;
            block.resize(4096, 0);
            out.extend(block);
        }
        out
    }

    #[test]
    fn each_name_is_given_with_what_the_finder_kept_for_it() {
        let mut place = 120u32.to_be_bytes().to_vec();
        place.extend(64u32.to_be_bytes());
        place.extend([0xff; 8]);
        // 2024-03-01 00:00:00 UTC, as seconds since 1904 times 65536.
        let seen = (1_709_251_200u64 + 2_082_844_800) * 65_536;
        let folder = file(&[
            (".", "bwsp", V::Blob(b"bplist00")),
            (".", "vstl", V::Kind(b"Nlsv")),
            ("budget.xlsx", "Iloc", V::Blob(&place)),
            ("budget.xlsx", "cmmt", V::Text("final")),
            ("gone.pdf", "Iloc", V::Blob(&place)),
            ("Projects", "dscl", V::Flag(true)),
            ("Projects", "lg1S", V::Comp(123_456)),
            ("Projects", "moDD", V::Time(seen)),
            ("Projects", "ph1S", V::Comp(126_976)),
            ("Projects", "vSrn", V::Long(1)),
            ("r\u{e9}sum\u{e9}.doc", "Iloc", V::Blob(&place)),
        ]);
        let trash = file(&[
            ("old plan.txt", "ptbL", V::Text("Users/ada/Documents/")),
            ("old plan.txt", "ptbN", V::Text("plan.txt")),
            ("x", "Iloc", V::Blob(&place)),
            ("y", "Iloc", V::Blob(&place)),
        ]);
        let entries = DsStore
            .parse(&[
                SourceFile::from_bytes("/Users/ada/Documents/.DS_Store", folder.clone()),
                SourceFile::from_bytes("/Users/ada/.Trash/.DS_Store", trash),
                SourceFile::from_bytes("/Users/ada/Desktop/.DS_Store", b"nothing".to_vec()),
                SourceFile::from_bytes("/Users/ada/Music/.DS_Store", folder[..4096 * 5].to_vec()),
            ])
            .unwrap();
        assert_declared_fields("ds_store", DsStore.fields(), &entries);

        let own = &entries[0];
        assert_eq!(own["username"], "ada");
        assert_eq!(own["folder"], "/Users/ada/Documents");
        assert_eq!(own["name"], ".");
        assert_eq!(own["path"], "/Users/ada/Documents");
        assert_eq!(own["records"], json!(["bwsp", "vstl"]));
        assert_eq!(own["view_style"], "list");
        assert_eq!(own["has_window_settings"], true);

        let sheet = &entries[1];
        assert_eq!(sheet["name"], "budget.xlsx");
        assert_eq!(sheet["path"], "/Users/ada/Documents/budget.xlsx");
        assert_eq!(sheet["icon_x"], 120);
        assert_eq!(sheet["icon_y"], 64);
        assert_eq!(sheet["comment"], "final");
        assert_eq!(entries[2]["name"], "gone.pdf");

        let inside = &entries[3];
        assert_eq!(inside["name"], "Projects");
        assert_eq!(inside["expanded"], true);
        assert_eq!(inside["logical_size"], 123_456);
        assert_eq!(inside["physical_size"], 126_976);
        assert_eq!(inside["modified"], 1_709_251_200_000i64);
        assert_eq!(
            inside["records"],
            json!(["dscl", "lg1S", "moDD", "ph1S", "vSrn"])
        );
        assert_eq!(entries[4]["name"], "r\u{e9}sum\u{e9}.doc");

        // The Trash's file says where a thing was put there from.
        let thrown = &entries[5];
        assert_eq!(thrown["folder"], "/Users/ada/.Trash");
        assert_eq!(thrown["name"], "old plan.txt");
        assert_eq!(thrown["original_folder"], "Users/ada/Documents/");
        assert_eq!(thrown["original_name"], "plan.txt");
        assert_eq!(thrown["original_path"], "/Users/ada/Documents/plan.txt");
        assert_eq!(entries[6]["name"], "x");
        assert_eq!(entries[7]["name"], "y");

        // What is not such a file is said.
        assert_eq!(entries[8]["folder"], "/Users/ada/Desktop");
        assert!(entries[8]["error"].is_string());

        // A file cut short: what its tree still reaches is given, and
        // that the rest is not is said.
        let rest = &entries[9..];
        assert!(rest.iter().any(|entry| entry["name"] == "budget.xlsx"));
        assert!(!rest
            .iter()
            .any(|entry| entry["name"] == "r\u{e9}sum\u{e9}.doc"));
        assert!(rest.last().unwrap()["error"].is_string());
    }

    #[test]
    fn a_damaged_file_is_refused_and_never_a_panic() {
        let place = [0u8; 16];
        let whole = file(&[
            ("a", "Iloc", V::Blob(&place)),
            ("b", "Iloc", V::Blob(&place)),
            ("c", "Iloc", V::Blob(&place)),
        ]);
        assert_eq!(records(&whole).unwrap().len(), 3);
        for cut in (0..whole.len()).step_by(97) {
            let _ = records(&whole[..cut]);
        }
        // Any byte of the header, the allocator and the nodes made wild.
        let mut wild = whole.clone();
        for at in (0..40).chain(4100..5200).chain(12_290..12_400) {
            for value in [0x00, 0x7f, 0xff] {
                wild[at] = value;
                let _ = records(&wild);
            }
            wild[at] = whole[at];
        }
        // A node that names itself as its own child does not go on for
        // ever.
        let root = 4 + 4096 * 3;
        wild[root + 8..root + 12].copy_from_slice(&2u32.to_be_bytes());
        assert!(records(&wild).is_err());
    }
}
