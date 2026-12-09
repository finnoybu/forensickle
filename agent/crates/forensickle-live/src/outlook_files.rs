//! Outlook's data files: where each user's mail is kept on this machine.
//!
//! Outlook keeps mail in files of its own: a `.pst` for an archive or an
//! account kept on the machine, an `.ost` for the copy of a mailbox that
//! lives on a server. They are where mail that was taken, or mail that
//! was hidden, would be, and they can be very large. This lists them and
//! reads the first bytes of each, which say how the file is laid out and
//! whether its contents are encoded. The mail in them is not read.
//!
//! Every profile folder is searched, however deep, for files ending
//! `.pst`, `.ost` or `.nst`. A file kept outside any profile is not found
//! here; the file table (`mft`) lists every file on a volume by name.
//!
//! The files themselves are kept in the package when a profile asks for
//! this artifact's sources, each with its hash as any kept source has. A
//! mail file is often many gigabytes, and is a source like any other: the
//! profile that keeps every source keeps these, and one that wants the
//! rest without them names this artifact and says not to. There is no
//! ceiling on a file's size. A file that would not
//! leave the reserve free on the drive the package is written to is not
//! kept, and the artifact's notes name it; the notes also say how much
//! was kept. Outlook holds its files open while it runs: a file it will
//! not share is read from the volume, as other locked sources are, and
//! is then what was on the disk at that moment.
//!
//! One entry for each file. Entry fields:
//!   path                 the file
//!   user_sid             the account whose profile it is in
//!   extension            pst, ost or nst
//!   size                 its size in bytes
//!   created, modified, accessed
//!                        its own times, UTC epoch ms
//!   kind                 what the file's header says it is: PST or OST
//!   format               ANSI (Outlook 97 to 2002, at most 2 GB),
//!                        Unicode, or Unicode with 4K pages (Outlook
//!                        2013 and later, for OST)
//!   format_version       the version number that says so
//!   encoding             how the contents are encoded: none,
//!                        compressible (the usual), or high. Neither is
//!                        encryption with a key: both are fixed
//!                        substitutions any reader undoes
//!   recorded_size        the size the header records for the file
//!   error                why the file could not be opened or its header
//!                        read. Outlook holds its files open while it
//!                        runs, and can refuse others

use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct OutlookFiles;

const FIELDS: [&str; 13] = [
    "path",
    "user_sid",
    "extension",
    "size",
    "created",
    "modified",
    "accessed",
    "kind",
    "format",
    "format_version",
    "encoding",
    "recorded_size",
    "error",
];

/// How deep under a profile a file is looked for.
const DEEPEST: usize = 24;

fn millis(time: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    let time = time.ok()?;
    Some(match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => after.as_millis() as i64,
        Err(before) => -(before.duration().as_millis() as i64),
    })
}

/// Which of the three kinds of file a name is, by how it ends.
fn extension(path: &Path) -> Option<&'static str> {
    let ending = path.extension()?.to_str()?.to_ascii_lowercase();
    ["pst", "ost", "nst"]
        .into_iter()
        .find(|known| *known == ending)
}

/// What a file's first bytes say of it.
fn header(data: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    if data.len() < 12 {
        return Err(format!(
            "the file is {} bytes, too short for a header",
            data.len()
        ));
    }
    if &data[..4] != b"!BDN" {
        return Err("the file does not begin as an Outlook data file does".into());
    }
    entry.insert(
        "kind".into(),
        json!(match &data[8..10] {
            b"SM" => Some("PST"),
            b"SO" => Some("OST"),
            _ => None,
        }),
    );
    let version = u16::from_le_bytes([data[10], data[11]]);
    entry.insert("format_version".into(), json!(version));
    // Where the header keeps the file's size and how it is encoded
    // depends on which of the two layouts it is.
    let (format, size_at, wide, encoding_at) = match version {
        14 | 15 => ("ANSI", 168, false, 461),
        36.. => ("Unicode, 4K pages", 184, true, 513),
        23.. => ("Unicode", 184, true, 513),
        _ => return Err(format!("the format version {version} is not a known one")),
    };
    entry.insert("format".into(), json!(format));
    let recorded = if wide {
        data.get(size_at..size_at + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default()))
    } else {
        data.get(size_at..size_at + 4)
            .map(|b| u64::from(u32::from_le_bytes(b.try_into().unwrap_or_default())))
    };
    entry.insert("recorded_size".into(), json!(recorded));
    let encoding = data
        .get(encoding_at)
        .ok_or("the header is cut short before it says how the file is encoded")?;
    entry.insert(
        "encoding".into(),
        json!(match encoding {
            0 => "none".to_string(),
            1 => "compressible".to_string(),
            2 => "high".to_string(),
            other => format!("0x{other:02x}"),
        }),
    );
    Ok(())
}

/// One file's entry.
fn describe(path: &Path, kind: &str, sid: Option<&str>) -> Value {
    use std::io::Read;
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("path".into(), json!(path.to_string_lossy()));
    entry.insert("user_sid".into(), json!(sid));
    entry.insert("extension".into(), json!(kind));
    let mut wrong = Vec::new();
    match std::fs::metadata(path) {
        Ok(found) => {
            entry.insert("size".into(), json!(found.len()));
            entry.insert("created".into(), json!(millis(found.created())));
            entry.insert("modified".into(), json!(millis(found.modified())));
            entry.insert("accessed".into(), json!(millis(found.accessed())));
        }
        Err(e) => wrong.push(format!("its size and times could not be read: {e}")),
    }
    let read = forensickle_core::last_access::open(path)
        .and_then(|file| {
            let mut start = Vec::new();
            file.take(1024).read_to_end(&mut start)?;
            Ok(start)
        })
        .map_err(|e| format!("it could not be opened: {e}"))
        .and_then(|start| header(&start, &mut entry));
    if let Err(e) = read {
        wrong.push(e);
    }
    entry.insert(
        "error".into(),
        json!((!wrong.is_empty()).then(|| wrong.join("; "))),
    );
    Value::Object(entry)
}

/// Every data file under a folder. Links to other folders are not
/// followed: a profile has several that lead back into itself.
fn find(folder: &Path, depth: usize, sid: Option<&str>, entries: &mut Vec<Value>) {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return;
    };
    let mut found: Vec<_> = listing.flatten().collect();
    found.sort_by_key(|item| item.file_name());
    for item in found {
        let Ok(kind) = item.file_type() else {
            continue;
        };
        let path = item.path();
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            if depth < DEEPEST {
                find(&path, depth + 1, sid, entries);
            }
        } else if let Some(ending) = extension(&path) {
            entries.push(describe(&path, ending, sid));
        }
    }
}

impl LiveCollector for OutlookFiles {
    fn artifact_id(&self) -> &'static str {
        "outlook_data_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let profiles = forensickle_core::profiles::Profiles::load();
        if let Some(error) = &profiles.error {
            return Err(LiveError::Failed(format!(
                "the profile folders could not be listed: {error}"
            )));
        }
        // Each folder as the list of profiles writes it, so that a path
        // found is the path as it is on the disk; compared in one case.
        let mut folders: Vec<(String, &str)> = profiles
            .as_listed()
            .iter()
            .map(|(folder, _)| (folder.to_lowercase().replace('/', "\\"), folder.as_str()))
            .collect();
        folders.sort_unstable();
        // A profile inside another is reached through the outer one.
        let mut entries = Vec::new();
        let mut searched: Vec<String> = Vec::new();
        for (lowered, folder) in folders {
            let inside = searched.iter().any(|outer| {
                lowered
                    .strip_prefix(outer.as_str())
                    .is_some_and(|rest| rest.starts_with('\\'))
            });
            if inside {
                continue;
            }
            searched.push(lowered);
            let before = entries.len();
            find(Path::new(folder), 0, None, &mut entries);
            for entry in &mut entries[before..] {
                let sid = entry["path"]
                    .as_str()
                    .and_then(|path| profiles.sid_for(path))
                    .map(str::to_string);
                entry["user_sid"] = json!(sid);
            }
        }
        Ok(entries)
    }

    /// The files themselves can be kept: see the note at the head of
    /// this file.
    fn found_files(&self, entries: &[Value]) -> Option<Vec<String>> {
        Some(
            entries
                .iter()
                .filter_map(|entry| entry["path"].as_str())
                .map(str::to_string)
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start of a data file of the newer layout.
    fn unicode(client: &[u8; 2], version: u16, encoding: u8, size: u64) -> Vec<u8> {
        let mut data = vec![0u8; 1024];
        data[..4].copy_from_slice(b"!BDN");
        data[8..10].copy_from_slice(client);
        data[10..12].copy_from_slice(&version.to_le_bytes());
        data[184..192].copy_from_slice(&size.to_le_bytes());
        data[513] = encoding;
        data
    }

    fn read(data: &[u8]) -> (Map<String, Value>, Result<(), String>) {
        let mut entry = Map::new();
        let result = header(data, &mut entry);
        (entry, result)
    }

    #[test]
    fn the_header_says_what_the_file_is_and_how_it_is_encoded() {
        let (entry, result) = read(&unicode(b"SM", 23, 1, 5_000_000));
        assert_eq!(result, Ok(()));
        assert_eq!(entry["kind"], "PST");
        assert_eq!(entry["format"], "Unicode");
        assert_eq!(entry["format_version"], 23);
        assert_eq!(entry["encoding"], "compressible");
        assert_eq!(entry["recorded_size"], 5_000_000);

        let (entry, _) = read(&unicode(b"SO", 36, 0, 1));
        assert_eq!(entry["kind"], "OST");
        assert_eq!(entry["format"], "Unicode, 4K pages");
        assert_eq!(entry["encoding"], "none");

        // The older layout keeps both elsewhere.
        let mut old = vec![0u8; 512];
        old[..4].copy_from_slice(b"!BDN");
        old[8..10].copy_from_slice(b"SM");
        old[10..12].copy_from_slice(&14u16.to_le_bytes());
        old[168..172].copy_from_slice(&271_360u32.to_le_bytes());
        old[461] = 2;
        let (entry, result) = read(&old);
        assert_eq!(result, Ok(()));
        assert_eq!(entry["format"], "ANSI");
        assert_eq!(entry["encoding"], "high");
        assert_eq!(entry["recorded_size"], 271_360);
    }

    #[test]
    fn a_file_that_is_not_one_or_is_cut_short_says_so() {
        assert!(read(b"PK\x03\x04 not a data file")
            .1
            .unwrap_err()
            .contains("begin"));
        assert!(read(b"!BDN").1.unwrap_err().contains("too short"));
        let mut cut = unicode(b"SM", 23, 1, 9);
        cut.truncate(300);
        let (entry, result) = read(&cut);
        assert_eq!(entry["recorded_size"], 9);
        assert!(result.unwrap_err().contains("cut short"));
    }

    #[test]
    fn data_files_are_found_at_any_depth_and_others_are_left() {
        let root = std::env::temp_dir().join(format!("forensickle-outlook-{}", std::process::id()));
        let deep = root.join("Documents").join("Outlook Files");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("archive.PST"), unicode(b"SM", 23, 1, 1024)).unwrap();
        std::fs::write(root.join("mail.ost"), b"locked or damaged").unwrap();
        std::fs::write(root.join("notes.txt"), b"not mail").unwrap();
        let mut entries = Vec::new();
        find(&root, 0, Some("S-1-5-21-1-2-3-1001"), &mut entries);
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("outlook_data_files", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let archive = &entries[0];
        assert!(archive["path"].as_str().unwrap().ends_with("archive.PST"));
        assert_eq!(archive["extension"], "pst");
        assert_eq!(archive["size"], 1024);
        assert_eq!(archive["kind"], "PST");
        assert_eq!(archive["user_sid"], "S-1-5-21-1-2-3-1001");
        assert!(archive["modified"].is_i64());
        assert_eq!(archive["error"], Value::Null);
        let other = &entries[1];
        assert_eq!(other["extension"], "ost");
        assert_eq!(other["size"], 17);
        assert_eq!(other["kind"], Value::Null);
        assert!(other["error"].as_str().unwrap().contains("begin"));
    }
}
