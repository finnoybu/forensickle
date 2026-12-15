//! The record macOS keeps of what changed on a volume, in the folder
//! `.fseventsd` at the volume's top.
//!
//! `fsevents`: one entry for each change recorded.
//!   source          the file the record is in
//!   file_modified   when that file was last written: the change was
//!                   made before then, and the record holds no time of
//!                   its own
//!   event_id        the change's number; they rise as time goes on
//!   path            what changed, from the top of the volume
//!   item_type       file, folder, hard_link or symbolic_link
//!   changes         what was done: created, removed, renamed, modified
//!                   and the rest, as the record's flags say
//!   flags           the flags as they are kept
//!   node_id         the file's number on the volume, where it is kept
//!
//! Each file is packed with gzip and holds pages. A page begins with
//! `1SLD`, `2SLD` or `3SLD` and its length; its records are a path that
//! ends in a zero, a number of eight bytes, flags of four, and, from
//! the second kind on, the file's number, with four bytes more in the
//! third kind.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::file_name;
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

const FIELDS: &[&str] = &[
    "source",
    "file_modified",
    "event_id",
    "path",
    "item_type",
    "changes",
    "flags",
    "node_id",
    "error",
];

/// What each flag says was done.
const CHANGES: [(u32, &str); 16] = [
    (0x0000_0001, "created"),
    (0x0000_0002, "removed"),
    (0x0000_0004, "metadata_modified"),
    (0x0000_0008, "renamed"),
    (0x0000_0010, "modified"),
    (0x0000_0020, "exchanged"),
    (0x0000_0040, "finder_info_modified"),
    (0x0000_0080, "folder_created"),
    (0x0000_0100, "permission_changed"),
    (0x0000_0200, "extended_attribute_modified"),
    (0x0000_0400, "extended_attribute_removed"),
    (0x0000_1000, "document_revision"),
    (0x0000_4000, "cloned"),
    (0x0008_0000, "last_hard_link_removed"),
    (0x0200_0000, "mounted"),
    (0x0400_0000, "unmounted"),
];

/// What each flag says the thing is. A hard link is marked as a file
/// too, so the links come first.
const TYPES: [(u32, &str); 4] = [
    (0x0010_0000, "hard_link"),
    (0x0040_0000, "symbolic_link"),
    (0x0080_0000, "file"),
    (0x0100_0000, "folder"),
];

/// The most a file is let unpack to. One is a few megabytes.
const LIMIT: u64 = 1024 * 1024 * 1024;

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("file_modified".into(), json!(source.modified));
    entry
}

fn failed(source: &SourceFile, why: &str) -> Value {
    let mut entry = blank(source);
    entry.insert("error".into(), json!(why));
    Value::Object(entry)
}

/// Gives each record of a file's unpacked pages to `each`, and says what
/// stopped the reading if something did.
fn records(
    data: &[u8],
    each: &mut dyn FnMut(&str, u64, u32, Option<i64>) -> Result<(), ParseError>,
) -> Result<Option<String>, ParseError> {
    let mut page = 0;
    while page < data.len() {
        let Some(header) = data.get(page..page + 12) else {
            return Ok(Some("a page is cut short".into()));
        };
        // The bytes after a record's flags: none, the file's number, or
        // the file's number and four more.
        let more = match &header[..4] {
            b"1SLD" => 0,
            b"2SLD" => 8,
            b"3SLD" => 12,
            _ => {
                return Ok(Some(
                    "a page does not begin as a page of changes does".into(),
                ))
            }
        };
        let length = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
        if length < 12 {
            return Ok(Some("a page gives a length it cannot have".into()));
        }
        let end = (page + length).min(data.len());
        let mut at = page + 12;
        while at < end {
            let Some(name) = data[at..end].iter().position(|byte| *byte == 0) else {
                return Ok(Some("a record's path does not end".into()));
            };
            let rest = at + name + 1;
            let Some(fixed) = data
                .get(rest..rest + 12 + more)
                .filter(|_| rest + 12 + more <= end)
            else {
                return Ok(Some("a record is cut short".into()));
            };
            let path = String::from_utf8_lossy(&data[at..at + name]);
            let id = u64::from_le_bytes(fixed[..8].try_into().unwrap_or_default());
            let flags = u32::from_le_bytes(fixed[8..12].try_into().unwrap_or_default());
            let node = (more > 0)
                .then(|| i64::from_le_bytes(fixed[12..20].try_into().unwrap_or_default()));
            each(&path, id, flags, node)?;
            at = rest + 12 + more;
        }
        page += length;
    }
    Ok(None)
}

pub struct FsEvents;

impl Parser for FsEvents {
    fn artifact_id(&self) -> &'static str {
        "fsevents"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        let (mut files, mut changes) = (0u64, 0u64);
        for source in sources {
            // The folder also holds the volume's identifier, as text.
            if file_name(&source.original_path) == "fseventsd-uuid" {
                continue;
            }
            files += 1;
            let packed = bytes_of(source)?;
            let mut data = Vec::new();
            let unpacked = flate2::read::MultiGzDecoder::new(packed.as_slice())
                .take(LIMIT)
                .read_to_end(&mut data);
            // What was unpacked before a file broke off is still read.
            let broken = unpacked.is_err();
            if broken && data.is_empty() {
                sink(failed(
                    source,
                    "the file is not packed as a file of changes is",
                ))?;
                continue;
            }
            let stopped = records(&data, &mut |path, id, flags, node| {
                let mut entry = blank(source);
                let done: Vec<&str> = CHANGES
                    .iter()
                    .filter(|(flag, _)| flags & flag != 0)
                    .map(|(_, name)| *name)
                    .collect();
                let kind = TYPES
                    .iter()
                    .find(|(flag, _)| flags & flag != 0)
                    .map(|(_, name)| *name);
                entry.insert("event_id".into(), json!(id));
                entry.insert("path".into(), json!(format!("/{path}")));
                entry.insert("item_type".into(), json!(kind));
                entry.insert("changes".into(), json!(done));
                entry.insert("flags".into(), json!(flags));
                entry.insert("node_id".into(), json!(node));
                changes += 1;
                sink(Value::Object(entry))
            })?;
            let why = stopped
                .or_else(|| broken.then(|| "the file breaks off before its end".to_string()));
            if let Some(why) = why {
                sink(failed(source, &why))?;
            }
        }
        Ok(json!({ "files": files, "changes": changes }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn record(path: &str, id: u64, flags: u32, node: Option<(i64, bool)>) -> Vec<u8> {
        let mut out = path.as_bytes().to_vec();
        out.push(0);
        out.extend(id.to_le_bytes());
        out.extend(flags.to_le_bytes());
        if let Some((node, third)) = node {
            out.extend(node.to_le_bytes());
            if third {
                out.extend([0; 4]);
            }
        }
        out
    }

    fn page(magic: &[u8; 4], records: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = records.concat();
        let mut out = magic.to_vec();
        out.extend([0; 4]);
        out.extend((body.len() as u32 + 12).to_le_bytes());
        out.extend(body);
        out
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut packer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packer.write_all(data).unwrap();
        packer.finish().unwrap()
    }

    #[test]
    fn a_hard_link_is_said_to_be_one_though_it_is_marked_a_file_too() {
        let data = page(
            b"2SLD",
            &[record("Users/ada/twice", 9, 0x0090_0001, Some((5, false)))],
        );
        let source = SourceFile::from_bytes(
            "/System/Volumes/Data/.fseventsd/0000000000a1b2c4",
            gzip(&data),
        );
        let entries = FsEvents.parse(&[source]).unwrap();
        assert_eq!(entries[0]["item_type"], json!("hard_link"));
    }

    #[test]
    fn each_change_is_an_entry_whichever_kind_of_page_it_is_in() {
        let mut data = page(
            b"1SLD",
            &[record("Users/ada/notes.txt", 100, 0x0080_0011, None)],
        );
        data.extend(page(
            b"2SLD",
            &[
                record("Users/ada/old", 101, 0x0100_0002, Some((77, false))),
                record("Volumes/Stick", 102, 0x0200_0000, Some((0, false))),
            ],
        ));
        data.extend(page(
            b"3SLD",
            &[record("Users/ada/link", 103, 0x0040_0208, Some((78, true)))],
        ));
        let mut source = SourceFile::from_bytes(
            "/System/Volumes/Data/.fseventsd/0000000000a1b2c3",
            gzip(&data),
        );
        source.modified = Some(1_700_000_000_000);
        let uuid = SourceFile::from_bytes(
            "/System/Volumes/Data/.fseventsd/fseventsd-uuid",
            b"A-1".to_vec(),
        );
        let mut entries = Vec::new();
        let summary = FsEvents
            .parse_each(&[uuid, source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("fsevents", FsEvents.fields(), &entries);
        assert_eq!(summary, json!({ "files": 1, "changes": 4 }));
        let first = &entries[0];
        assert_eq!(
            (&first["path"], &first["event_id"], &first["item_type"]),
            (&json!("/Users/ada/notes.txt"), &json!(100), &json!("file"))
        );
        assert_eq!(
            (&first["changes"], &first["node_id"], &first["flags"]),
            (
                &json!(["created", "modified"]),
                &Value::Null,
                &json!(0x0080_0011)
            )
        );
        assert_eq!(first["file_modified"], json!(1_700_000_000_000i64));
        assert_eq!(
            (
                &entries[1]["item_type"],
                &entries[1]["changes"],
                &entries[1]["node_id"]
            ),
            (&json!("folder"), &json!(["removed"]), &json!(77))
        );
        assert_eq!(
            (&entries[2]["item_type"], &entries[2]["changes"]),
            (&Value::Null, &json!(["mounted"]))
        );
        assert_eq!(
            (&entries[3]["item_type"], &entries[3]["node_id"]),
            (&json!("symbolic_link"), &json!(78))
        );
        assert_eq!(
            entries[3]["changes"],
            json!(["renamed", "extended_attribute_modified"])
        );
    }

    #[test]
    fn a_file_that_is_not_one_or_breaks_off_says_so_and_keeps_what_was_read() {
        let plain = SourceFile::from_bytes("/.fseventsd/000000000000aaaa", b"not packed".to_vec());
        let mut data = page(
            b"2SLD",
            &[record("Users/ada/kept", 5, 0x0080_0001, Some((9, false)))],
        );
        data.extend(b"XSLD\0\0\0\0\x20\0\0\0");
        let odd = SourceFile::from_bytes("/.fseventsd/000000000000bbbb", gzip(&data));
        let mut cut = page(
            b"2SLD",
            &[record("Users/ada/whole", 6, 0x0080_0001, Some((9, false)))],
        );
        let length = cut.len() as u32 + 30;
        cut[8..12].copy_from_slice(&length.to_le_bytes());
        cut.extend(b"Users/ada/half\0\x01\x02");
        let short = SourceFile::from_bytes("/.fseventsd/000000000000cccc", gzip(&cut));
        let entries = FsEvents.parse(&[plain, odd, short]).unwrap();
        crate::assert_declared_fields("fsevents", FsEvents.fields(), &entries);
        assert_eq!(entries.len(), 5);
        assert!(entries[0]["error"].is_string() && entries[0]["path"].is_null());
        assert_eq!(
            (&entries[1]["path"], &entries[1]["error"]),
            (&json!("/Users/ada/kept"), &Value::Null)
        );
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .contains("does not begin"));
        assert_eq!(entries[3]["path"], json!("/Users/ada/whole"));
        assert!(entries[4]["error"].as_str().unwrap().contains("cut short"));
    }

    /// Reads the files of changes in the folder `FS_FSEVENTS` names, and
    /// prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_FSEVENTS") else {
            return;
        };
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .map(|file| {
                SourceFile::from_bytes(
                    file.path().to_string_lossy().into_owned(),
                    std::fs::read(file.path()).unwrap(),
                )
            })
            .collect();
        let (mut failed, mut typed, mut nodes, mut none) = (0u64, 0u64, 0u64, 0u64);
        let mut kinds = std::collections::BTreeMap::new();
        let summary = FsEvents
            .parse_each(&sources, &mut |entry| {
                failed += u64::from(!entry["error"].is_null());
                typed += u64::from(!entry["item_type"].is_null());
                nodes += u64::from(!entry["node_id"].is_null());
                let changes = entry["changes"].as_array().cloned().unwrap_or_default();
                none += u64::from(changes.is_empty());
                for change in changes {
                    *kinds
                        .entry(change.as_str().unwrap_or_default().to_string())
                        .or_insert(0u64) += 1;
                }
                Ok(())
            })
            .unwrap();
        println!("{summary}: {failed} with an error, {typed} with a type, {nodes} with a node, {none} with no change named");
        println!("{kinds:?}");
    }
}
