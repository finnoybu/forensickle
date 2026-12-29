//! `%SYSTEMROOT%\XtaCache\*.jc`: programs made for Intel processors that
//! ran on Windows for ARM.
//!
//! Windows on ARM runs x86 and x64 programs by translating their code as
//! they run. So that the work is not done again, a service keeps what was
//! translated: one file for each program or library, from each place it
//! was loaded from, written the first time it is used and added to after.
//! A file stays when its program is deleted. No Windows for Intel
//! processors has the folder.
//!
//! A file's name says most of it:
//!
//!   NOTES.EXE.<32 hex>.<32 hex>.x64se.mp.2.jc
//!
//! the module's name, a value that changes when the module's own file
//! does, a value that is the same for the same path, the kind of code
//! translated (`x86`, or `x64se` for x64), and a number that goes up as
//! the cache for that module is written again.
//!
//! The file begins `XTAC`. Its header gives, as an offset and a length in
//! bytes each, the module's name (at 0x14) and its full path as the
//! kernel names it, `\DEVICE\HARDDISKVOLUME3\...` (at 0x1C), both UTF-16.
//! Only those are read: the rest is the translated code.
//!
//! One entry for each file. Entry fields:
//!   source             the cache file
//!   file_created       when the file was made: about when the module
//!                      first ran from that place, UTC epoch ms
//!   file_modified, file_accessed
//!                      the file's other times
//!   file_size          its size in bytes
//!   module             the module's name, from inside the file, or from
//!                      the file's name where the file could not be read
//!   module_path        where the module was loaded from, from inside the
//!                      file
//!   architecture       `x86` or `x64`
//!   module_hash, path_hash
//!                      the two values in the name
//!   sequence           the number in the name
//!   version            the format's version, from the header
//!   error              why the file or its name could not be read

use std::io::{Read, Seek, SeekFrom};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{ParseError, Parser, SourceFile};

pub struct XtaCache;

const FIELDS: [&str; 13] = [
    "source",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_size",
    "module",
    "module_path",
    "architecture",
    "module_hash",
    "path_hash",
    "sequence",
    "version",
    "error",
];

const SIGNATURE: &[u8; 4] = b"XTAC";
const HEADER: usize = 0x24;
/// No name or path is longer than a Windows path can be, in bytes.
const LONGEST: usize = 2 * 32_768;

/// What a cache file's name says.
struct Named {
    module: String,
    module_hash: String,
    path_hash: String,
    architecture: String,
    sequence: u64,
}

fn is_hash(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads `MODULE.<hash>.<hash>.<kind>.mp.<number>.jc`. The module's own
/// name may hold dots, so the name is read from its end.
fn named(file_name: &str) -> Option<Named> {
    let mut parts = file_name.rsplitn(7, '.');
    let extension = parts.next()?;
    let sequence = parts.next()?.parse().ok()?;
    let _mp = parts.next()?;
    let kind = parts.next()?;
    let path_hash = parts.next()?;
    let module_hash = parts.next()?;
    let module = parts.next()?;
    if !extension.eq_ignore_ascii_case("jc")
        || module.is_empty()
        || !is_hash(path_hash)
        || !is_hash(module_hash)
    {
        return None;
    }
    Some(Named {
        module: module.to_string(),
        module_hash: module_hash.to_string(),
        path_hash: path_hash.to_string(),
        architecture: if kind.eq_ignore_ascii_case("x64se") {
            "x64".to_string()
        } else {
            kind.to_string()
        },
        sequence,
    })
}

/// What the file itself says: the format's version, the module's name and
/// its path.
struct Held {
    version: u32,
    module: String,
    module_path: String,
}

fn text_at(file: &mut (impl Read + Seek), offset: u32, length: u32) -> Result<String, String> {
    let length = length as usize;
    if length > LONGEST || length % 2 != 0 {
        return Err(format!("a length of {length} bytes cannot be a name"));
    }
    let mut bytes = vec![0u8; length];
    file.seek(SeekFrom::Start(offset as u64))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(|_| format!("the file ends before the {length} bytes at {offset}"))?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string())
}

fn held(file: &mut (impl Read + Seek)) -> Result<Held, String> {
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header)
        .map_err(|_| "the file is shorter than its header".to_string())?;
    if &header[..4] != SIGNATURE {
        return Err("the file does not begin as a translation cache does".to_string());
    }
    let word = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    Ok(Held {
        version: word(0x04),
        module: text_at(file, word(0x14), word(0x18))?,
        module_path: text_at(file, word(0x1C), word(0x20))?,
    })
}

fn read(source: &SourceFile) -> Value {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert("file_size".into(), json!(source.size));

    let mut problems = Vec::new();
    let file_name = source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&source.original_path);
    match named(file_name) {
        Some(named) => {
            entry.insert("module".into(), json!(named.module));
            entry.insert("module_hash".into(), json!(named.module_hash));
            entry.insert("path_hash".into(), json!(named.path_hash));
            entry.insert("architecture".into(), json!(named.architecture));
            entry.insert("sequence".into(), json!(named.sequence));
        }
        None => problems.push("the file's name is not a translation cache's".to_string()),
    }
    match source
        .open()
        .map_err(|e| e.to_string())
        .and_then(|mut file| held(&mut file))
    {
        Ok(held) => {
            entry.insert("version".into(), json!(held.version));
            if !held.module.is_empty() {
                entry.insert("module".into(), json!(held.module));
            }
            entry.insert("module_path".into(), json!(held.module_path));
        }
        Err(problem) => problems.push(problem),
    }
    if !problems.is_empty() {
        entry.insert("error".into(), json!(problems.join("; ")));
    }
    Value::Object(entry)
}

impl Parser for XtaCache {
    fn artifact_id(&self) -> &'static str {
        "xta_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        Ok(sources.iter().map(read).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = r"C:\Windows\XtaCache";
    const FIRST: &str = "0123456789ABCDEF0123456789ABCDEF";
    const SECOND: &str = "FEDCBA9876543210FEDCBA9876543210";

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// A cache file as Windows lays one out: the header, the module's
    /// name straight after it, translated code, and the path near the end.
    fn cache(module: &str, path: &str) -> Vec<u8> {
        let name = utf16(module);
        let path = utf16(path);
        let name_at = 0x38u32;
        let path_at = name_at + name.len() as u32 + 64;
        let mut file = SIGNATURE.to_vec();
        file.extend(0x34u32.to_le_bytes());
        file.extend([0u8; 12]);
        file.extend(name_at.to_le_bytes());
        file.extend((name.len() as u32).to_le_bytes());
        file.extend(path_at.to_le_bytes());
        file.extend((path.len() as u32).to_le_bytes());
        file.resize(name_at as usize, 0);
        file.extend(name);
        file.resize(path_at as usize, 0xCC);
        file.extend(path);
        file.extend([0, 0, 0xCC, 0xCC]);
        file
    }

    fn at(name: &str) -> String {
        format!(r"{FOLDER}\{name}")
    }

    #[test]
    fn a_file_says_what_ran_from_where_and_for_which_processor() {
        let mut source = SourceFile::from_bytes(
            at(&format!("NOTES.EXE.{FIRST}.{SECOND}.x64se.mp.2.jc")),
            cache(
                "NOTES.EXE",
                r"\DEVICE\HARDDISKVOLUME3\USERS\ADA\TOOLS\NOTES.EXE",
            ),
        );
        source.created = Some(1_709_251_200_000);
        source.modified = Some(1_709_337_600_000);
        source.size = Some(4096);
        let old = SourceFile::from_bytes(
            at(&format!("LIB.CORE.DLL.{SECOND}.{FIRST}.x86.mp.1.jc")),
            cache(
                "LIB.CORE.DLL",
                r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSWOW64\LIB.CORE.DLL",
            ),
        );
        let entries = XtaCache.parse(&[source, old]).unwrap();
        crate::assert_declared_fields("xta_cache", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["module"], "NOTES.EXE");
        assert_eq!(
            first["module_path"],
            r"\DEVICE\HARDDISKVOLUME3\USERS\ADA\TOOLS\NOTES.EXE"
        );
        assert_eq!(first["architecture"], "x64");
        assert_eq!(first["module_hash"], FIRST);
        assert_eq!(first["path_hash"], SECOND);
        assert_eq!(first["sequence"], 2);
        assert_eq!(first["version"], 0x34);
        assert_eq!(first["file_created"], 1_709_251_200_000i64);
        assert_eq!(first["file_modified"], 1_709_337_600_000i64);
        assert_eq!(first["file_size"], 4096);
        assert_eq!(first["error"], Value::Null);
        // A module's own name may hold dots.
        let second = &entries[1];
        assert_eq!(second["module"], "LIB.CORE.DLL");
        assert_eq!(second["architecture"], "x86");
        assert_eq!(second["module_hash"], SECOND);
        assert_eq!(second["sequence"], 1);
    }

    #[test]
    fn a_damaged_file_still_gives_what_its_name_says() {
        let name = at(&format!("NOTES.EXE.{FIRST}.{SECOND}.x86.mp.1.jc"));
        let whole = cache("NOTES.EXE", r"\DEVICE\HARDDISKVOLUME3\NOTES.EXE");
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes(name.clone(), whole[..end].to_vec());
            let entries = XtaCache.parse(&[cut]).unwrap();
            crate::assert_declared_fields("xta_cache", &FIELDS, &entries);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0]["module"], "NOTES.EXE");
            assert_eq!(entries[0]["path_hash"], SECOND);
            // The path is the last thing in the file that is read.
            if end < whole.len() - 4 {
                assert!(entries[0]["error"].is_string(), "cut at {end}");
                assert_eq!(entries[0]["module_path"], Value::Null);
            }
        }

        let junk = SourceFile::from_bytes(
            name.clone(),
            b"not a cache, though long enough to be one".to_vec(),
        );
        let entries = XtaCache.parse(&[junk]).unwrap();
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("does not begin"));

        // A length no path could have is not followed.
        let mut wild = whole.clone();
        wild[0x20..0x24].copy_from_slice(&0x7FFF_FFFEu32.to_le_bytes());
        let entries = XtaCache
            .parse(&[SourceFile::from_bytes(name, wild)])
            .unwrap();
        assert!(entries[0]["error"].as_str().unwrap().contains("cannot be"));
        assert_eq!(entries[0]["version"], Value::Null);
    }

    #[test]
    fn a_name_of_another_shape_is_said_and_the_file_still_read() {
        let odd = SourceFile::from_bytes(
            at("leftover.jc"),
            cache("NOTES.EXE", r"\DEVICE\HARDDISKVOLUME3\NOTES.EXE"),
        );
        let entries = XtaCache.parse(&[odd]).unwrap();
        crate::assert_declared_fields("xta_cache", &FIELDS, &entries);
        assert_eq!(entries[0]["module"], "NOTES.EXE");
        assert_eq!(
            entries[0]["module_path"],
            r"\DEVICE\HARDDISKVOLUME3\NOTES.EXE"
        );
        assert_eq!(entries[0]["architecture"], Value::Null);
        assert!(entries[0]["error"].as_str().unwrap().contains("name"));

        assert!(named(&format!("A.EXE.{FIRST}.short.x86.mp.1.jc")).is_none());
        assert!(named(&format!("A.EXE.{FIRST}.{SECOND}.x86.mp.one.jc")).is_none());
        assert!(named(&format!("A.EXE.{FIRST}.{SECOND}.x86.mp.1.txt")).is_none());
    }
}
