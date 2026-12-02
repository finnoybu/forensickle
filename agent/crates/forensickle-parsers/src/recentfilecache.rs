//! `RecentFileCache.bcf`: programs Windows 7 saw run and had not yet
//! taken stock of.
//!
//! On Windows 7, Server 2008 R2 and Windows 8.0 the Application Experience
//! service notes each program started since its daily task last ran, so
//! that the task can record it. Until then the list is here: full paths
//! of programs that ran in the last day or so, including ones since
//! deleted. Later Windows keeps this in Amcache.hve and has no such file.
//!
//! The file is a 20-byte header, then for each program the length of its
//! path in characters, the path in UTF-16, and two zero bytes.
//!
//! One entry for each path. Entry fields:
//!   source             the cache file
//!   file_created, file_modified, file_accessed
//!                      the file's own times, UTC epoch ms: the paths
//!                      carry no times, and the file was last written
//!                      when the last of them ran
//!   index              the path's place in the file, from 0
//!   offset             where in the file it begins
//!   path               the program
//!   error              why the file could not be read, or where it stops
//!                      making sense

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::{ParseError, Parser, SourceFile};

pub struct RecentFileCache;

const FIELDS: [&str; 8] = [
    "source",
    "file_created",
    "file_modified",
    "file_accessed",
    "index",
    "offset",
    "path",
    "error",
];

const HEADER: usize = 20;
const SIGNATURE: [u8; 4] = [0xFE, 0xFF, 0xEE, 0xFF];

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry
}

fn read(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let data = bytes_of(source)?;
    let mut stopped = |reason: String| {
        let mut entry = blank(source);
        entry.insert("error".into(), json!(reason));
        entries.push(Value::Object(entry));
    };
    if data.len() < HEADER || data[..4] != SIGNATURE {
        stopped("the file does not begin as a RecentFileCache does".to_string());
        return Ok(());
    }
    let mut found = Vec::new();
    let mut problem = None;
    let mut at = HEADER;
    while at < data.len() {
        let length = data
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
        // Nothing but its length says where a path ends, so a length that
        // cannot be right ends the reading.
        let text = length
            .and_then(|length| data.get(at + 4..(at + 4).checked_add(length.checked_mul(2)?)?));
        let Some(text) = text else {
            problem = Some(format!(
                "at byte {at} there is not a path where one should begin"
            ));
            break;
        };
        let units: Vec<u16> = text
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let mut entry = blank(source);
        entry.insert("index".into(), json!(found.len()));
        entry.insert("offset".into(), json!(at));
        entry.insert("path".into(), json!(String::from_utf16_lossy(&units)));
        found.push(Value::Object(entry));
        at += 4 + text.len() + 2;
    }
    entries.append(&mut found);
    if let Some(problem) = problem {
        let mut entry = blank(source);
        entry.insert("error".into(), json!(problem));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for RecentFileCache {
    fn artifact_id(&self) -> &'static str {
        "recentfilecache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            read(source, &mut entries)?;
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = r"C:\Windows\AppCompat\Programs\RecentFileCache.bcf";

    fn cache(paths: &[&str]) -> Vec<u8> {
        let mut file = SIGNATURE.to_vec();
        file.extend([0x11, 0x22, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        for path in paths {
            let units: Vec<u16> = path.encode_utf16().collect();
            file.extend((units.len() as u32).to_le_bytes());
            file.extend(units.iter().flat_map(|u| u.to_le_bytes()));
            file.extend([0, 0]);
        }
        file
    }

    #[test]
    fn each_path_is_an_entry_in_the_order_the_file_has_them() {
        let mut source = SourceFile::from_bytes(
            PATH,
            cache(&[r"c:\windows\system32\calc.exe", r"c:\users\ada\té mp\a.exe"]),
        );
        source.modified = Some(1_709_251_200_000);
        let entries = RecentFileCache.parse(&[source]).unwrap();
        crate::assert_declared_fields("recentfilecache", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["path"], r"c:\windows\system32\calc.exe");
        assert_eq!(entries[0]["index"], 0);
        assert_eq!(entries[0]["offset"], 20);
        assert_eq!(entries[0]["file_modified"], 1_709_251_200_000i64);
        assert_eq!(entries[1]["path"], r"c:\users\ada\té mp\a.exe");
        assert_eq!(entries[1]["index"], 1);
        assert_eq!(entries[1]["offset"], 20 + 4 + 28 * 2 + 2);
        assert_eq!(entries[1]["error"], Value::Null);

        // A cache with nothing in it yet is not an error.
        let empty = RecentFileCache
            .parse(&[SourceFile::from_bytes(PATH, cache(&[]))])
            .unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn damage_is_said_and_what_came_before_it_is_kept() {
        let junk = SourceFile::from_bytes(PATH, b"not a cache at all, though long enough".to_vec());
        let entries = RecentFileCache.parse(&[junk]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());

        let whole = cache(&[r"c:\a.exe", r"c:\b.exe", r"c:\c.exe"]);
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes(PATH, whole[..end].to_vec());
            let entries = RecentFileCache.parse(&[cut]).unwrap();
            crate::assert_declared_fields("recentfilecache", &FIELDS, &entries);
            assert!(entries.len() <= 4);
        }
        // A length that runs past the file ends the reading there.
        let mut wild = whole.clone();
        let second = 20 + 4 + 8 * 2 + 2;
        wild[second + 3] = 0x7F;
        let entries = RecentFileCache
            .parse(&[SourceFile::from_bytes(PATH, wild)])
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["path"], r"c:\a.exe");
        assert!(entries[1]["error"].as_str().unwrap().contains("at byte 42"));
    }

    /// Run by hand against a real cache: `RFC=<file> cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn dump() {
        let path = std::env::var("RFC").unwrap();
        let entries = RecentFileCache
            .parse(&[SourceFile::from_bytes(PATH, std::fs::read(path).unwrap())])
            .unwrap();
        for entry in entries {
            println!(
                "{}",
                entry["path"].as_str().or(entry["error"].as_str()).unwrap()
            );
        }
    }
}
