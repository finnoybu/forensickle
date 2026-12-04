//! Explorer's thumbnail and icon caches: the small pictures Windows drew
//! for files and programs, kept after the files themselves are gone.
//!
//! Each user's `AppData\Local\Microsoft\Windows\Explorer` holds two sets
//! of files of the same kind: `thumbcache_*.db` for pictures of files'
//! contents and `iconcache_*.db` for icons, one file for each size, and
//! an index (`thumbcache_idx.db`, `iconcache_idx.db`) saying where in
//! those files each picture is. A picture is kept under a 64-bit
//! identifier, and it stays when the file it was drawn from is deleted,
//! moved or on a drive since unplugged: that a picture of it is here
//! shows the file was once in a folder this user looked at. The same
//! identifier is what the Windows Search index keeps against a file's
//! path (`System_ThumbnailCacheId`), which is how a picture is tied back
//! to a name.
//!
//! Older than both, and still written, is `AppData\Local\IconCache.db`:
//! a list of the programs, libraries and shortcuts whose icons Explorer
//! showed, by path. A program named there was on this machine, or on a
//! drive attached to it, when the user looked at it.
//!
//! A cache file is a short header and then records one after another,
//! each a description and the picture's bytes, up to the place the header
//! gives as the first free one. Records the index no longer points at are
//! still read: they are pictures the cache replaced or let go of.
//!
//! One entry for each picture, one for each identifier the index has with
//! no picture left, and (for icons) one for each path in `IconCache.db`.
//! Entry fields:
//!   source, username, user_sid   the file read, and whose profile it is in
//!   file_created, file_modified, file_accessed
//!                      the file's own times, UTC epoch ms
//!   record             `picture`, `index` (an identifier with no picture
//!                      left) or `location` (a path in `IconCache.db`)
//!   cache_version      the version the file says it is
//!   size_name          which of the files, as its name has it: `96`,
//!                      `256`, `wide` and so on
//!   offset             where in the file the record begins
//!   cache_id           the picture's identifier, 16 hex digits
//!   name               the name the record carries, usually the
//!                      identifier again
//!   width, height      in pixels, where the record says
//!   data_size          bytes of picture; 0 where the cache holds the
//!                      identifier at this size but no picture
//!   image_type         `bmp`, `png`, `jpeg` or `other`
//!   data_sha256        of the picture's bytes
//!   data_checksum, header_checksum
//!                      as the record has them, in hex; not checked
//!   indexed            true if the index points at this record, false if
//!                      it does not (a picture replaced or let go of),
//!                      empty if no index was read with the file
//!   index_flags        what the index keeps beside the identifier, hex
//!   error              why a file could not be read, or where it stops
//!                      making sense
//! and for icons only:
//!   section            which of the lists in `IconCache.db`, from 1
//!   entry_flags        the mark a path in the first list carries, hex
//!   path               the program, library or shortcut
//!   path_written       the same path as it was first given, with its
//!                      capitals
//!   icon_index         the number kept with a path: for a library,
//!                      which of its icons (negative for a resource
//!                      number); otherwise a mark of Windows' own. A
//!                      place given by its steps has none
//!   image_slot         the icon's place in Explorer's own list
//!   trailer            what else follows the path, in hex
//!
//! The pictures themselves are in the cache files, which are kept when
//! the profile asks for sources; they are described here, not drawn.

use std::collections::HashMap;
use std::io::{BufReader, Read, Seek, SeekFrom};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{shellitem, ParseError, Parser, SourceFile};

pub struct ThumbnailCache;
pub struct IconCache;

const PICTURE_FIELDS: [&str; 22] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "record",
    "cache_version",
    "size_name",
    "offset",
    "cache_id",
    "name",
    "width",
    "height",
    "data_size",
    "image_type",
    "data_sha256",
    "data_checksum",
    "header_checksum",
    "indexed",
    "index_flags",
    "error",
];

const ICON_FIELDS: [&str; 29] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "record",
    "cache_version",
    "size_name",
    "offset",
    "cache_id",
    "name",
    "width",
    "height",
    "data_size",
    "image_type",
    "data_sha256",
    "data_checksum",
    "header_checksum",
    "indexed",
    "index_flags",
    "error",
    "section",
    "entry_flags",
    "path",
    "path_written",
    "icon_index",
    "image_slot",
    "trailer",
];

/// The version current Windows writes, and the only one whose index is
/// read.
const CURRENT: u32 = 0x20;
/// How many sizes an index of that version has a place for.
const SLOTS: usize = 14;
/// Bytes before the first entry of such an index, and in each entry.
const INDEX_HEADER: usize = 144;
const INDEX_ENTRY: usize = 16 + SLOTS * 4;
/// No name a record carries is longer than this; a longer one is damage.
const NAME_LIMIT: u32 = 1024;

fn blank(fields: &[&str], source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert("record".into(), json!(record));
    entry
}

fn failed(fields: &[&str], source: &SourceFile, record: &str, why: String) -> Value {
    let mut entry = blank(fields, source, record);
    entry.insert("error".into(), json!(why));
    Value::Object(entry)
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn wide(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The file's name without its folder, in small letters, and the folder.
fn split(path: &str) -> (String, String) {
    let lower = path.to_ascii_lowercase();
    match lower.rfind(['\\', '/']) {
        Some(at) => (lower[..at].to_string(), lower[at + 1..].to_string()),
        None => (String::new(), lower),
    }
}

/// What a file of a family is: the index, or the pictures of one size.
enum Role {
    Index,
    Size(String),
}

fn role(name: &str, family: &str) -> Option<Role> {
    let rest = name.strip_prefix(family)?.strip_prefix('_')?;
    let rest = rest.strip_suffix(".db")?;
    Some(if rest == "idx" {
        Role::Index
    } else {
        Role::Size(rest.to_string())
    })
}

/// What an index says of one identifier.
struct Indexed {
    flags: u64,
    places: [i32; SLOTS],
}

/// Reads an index. An index of a version other than the current one is
/// not read, and that is said.
fn index(data: &[u8]) -> Result<HashMap<u64, Indexed>, String> {
    let start = if data.get(4..8) == Some(b"IMMM") {
        4
    } else if data.get(0..4) == Some(b"IMMM") {
        0
    } else {
        return Err("not a cache index: it does not begin as one".into());
    };
    let version = u32_at(data, start + 4).ok_or("the index stops inside its header")?;
    if version != CURRENT || start != 4 {
        return Err(format!(
            "an index of version {version} is not read; the pictures are"
        ));
    }
    let mut found = HashMap::new();
    let mut at = INDEX_HEADER;
    while let Some(entry) = data.get(at..at + INDEX_ENTRY) {
        at += INDEX_ENTRY;
        let id = u64_at(entry, 0).unwrap_or(0);
        if id == 0 {
            continue;
        }
        let mut places = [-1i32; SLOTS];
        for (slot, place) in places.iter_mut().enumerate() {
            *place = u32_at(entry, 16 + slot * 4).unwrap_or(u32::MAX) as i32;
        }
        found.insert(
            id,
            Indexed {
                flags: u64_at(entry, 8).unwrap_or(0),
                places,
            },
        );
    }
    Ok(found)
}

fn image_type(start: &[u8]) -> &'static str {
    if start.starts_with(b"BM") {
        "bmp"
    } else if start.starts_with(b"\x89PNG") {
        "png"
    } else if start.starts_with(&[0xFF, 0xD8]) {
        "jpeg"
    } else {
        "other"
    }
}

/// Walks the records of one cache file, giving an entry for each.
fn pictures(
    fields: &[&str],
    source: &SourceFile,
    size_name: &str,
    known: Option<&HashMap<u64, Indexed>>,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let opened = source.open().map_err(|e| format!("cannot read: {e}"))?;
    let mut file = BufReader::with_capacity(1 << 16, opened);
    let length = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("cannot read: {e}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("cannot read: {e}"))?;

    let mut header = [0u8; 28];
    let got = read_up_to(&mut file, &mut header);
    let header = &header[..got];
    if header.get(0..4) != Some(b"CMMM") {
        return Err("not a cache file: it does not begin as one".into());
    }
    let version = u32_at(header, 4).ok_or("stops inside its header")?;
    let kind = u32_at(header, 8).ok_or("stops inside its header")?;
    // Where the records begin and where the first free place is. Later
    // versions put a word before the two.
    let (first, free, fixed) = match version {
        0x14 | 0x15 => (u32_at(header, 12), u32_at(header, 16), 48),
        _ => (u32_at(header, 16), u32_at(header, 20), 56),
    };
    let fixed: u64 = if version == 0x14 { 56 } else { fixed };
    let (Some(first), Some(free)) = (first, free) else {
        // A file of a size nothing was ever drawn at is only its header.
        return Ok(());
    };
    let end = u64::from(free).min(length);
    let mut at = u64::from(first);

    while at + fixed <= end {
        let mut entry = blank(fields, source, "picture");
        entry.insert("cache_version".into(), json!(version));
        entry.insert("size_name".into(), json!(size_name));
        entry.insert("offset".into(), json!(at));

        let mut record = [0u8; 56];
        let record = &mut record[..fixed as usize];
        if file.seek(SeekFrom::Start(at)).is_err() || file.read_exact(record).is_err() {
            entry.insert("error".into(), json!("the record could not be read"));
            out.push(Value::Object(entry));
            break;
        }
        if &record[0..4] != b"CMMM" {
            entry.insert(
                "error".into(),
                json!("no record begins here; the rest of the file is not read"),
            );
            out.push(Value::Object(entry));
            break;
        }
        let size = u64::from(u32_at(record, 4).unwrap_or(0));
        let id = u64_at(record, 8).unwrap_or(0);
        // The oldest layout has four letters of the file's kind after the
        // identifier; the next has neither those nor a width and height.
        let after = if version == 0x14 { 24 } else { 16 };
        let name_size = u32_at(record, after).unwrap_or(0);
        let padding = u32_at(record, after + 4).unwrap_or(0);
        let data_size = u32_at(record, after + 8).unwrap_or(0);
        let (dimensions, sums) = if fixed == 56 && version != 0x14 {
            (Some(after + 12), after + 24)
        } else {
            (None, after + 16)
        };

        entry.insert("cache_id".into(), json!(format!("{id:016x}")));
        if let Some(at) = dimensions {
            entry.insert("width".into(), json!(u32_at(record, at)));
            entry.insert("height".into(), json!(u32_at(record, at + 4)));
        }
        entry.insert("data_size".into(), json!(data_size));
        entry.insert(
            "data_checksum".into(),
            json!(format!("{:016x}", u64_at(record, sums).unwrap_or(0))),
        );
        entry.insert(
            "header_checksum".into(),
            json!(format!("{:016x}", u64_at(record, sums + 8).unwrap_or(0))),
        );
        if let Some(known) = known {
            let listed = known.get(&id);
            let here = listed.is_some_and(|listed| {
                listed
                    .places
                    .get(kind as usize)
                    .is_some_and(|&place| place >= 0 && place as u64 == at)
            });
            entry.insert("indexed".into(), json!(here));
            if let Some(listed) = listed {
                entry.insert(
                    "index_flags".into(),
                    json!(format!("{:016x}", listed.flags)),
                );
            }
        }

        let body = fixed + u64::from(name_size) + u64::from(padding);
        let whole = body + u64::from(data_size);
        if size < fixed || name_size > NAME_LIMIT || whole > size || at + size > length {
            entry.insert(
                "error".into(),
                json!("the record's sizes do not agree; the rest of the file is not read"),
            );
            out.push(Value::Object(entry));
            break;
        }
        let mut name = vec![0u8; name_size as usize];
        if file.read_exact(&mut name).is_ok() {
            entry.insert("name".into(), json!(wide(&name)));
        }
        if data_size > 0 {
            let read = file.seek(SeekFrom::Start(at + body)).and_then(|_| {
                let mut start = [0u8; 4];
                let got = read_up_to(&mut file, &mut start);
                file.seek(SeekFrom::Start(at + body))?;
                let taken = (&mut file).take(u64::from(data_size));
                let (sha256, _) = forensickle_core::hash::hash_reader(taken)?;
                Ok((image_type(&start[..got]), sha256))
            });
            match read {
                Ok((kind, sha256)) => {
                    entry.insert("image_type".into(), json!(kind));
                    entry.insert("data_sha256".into(), json!(sha256));
                }
                Err(e) => {
                    entry.insert("error".into(), json!(format!("the picture: {e}")));
                }
            }
        }
        out.push(Value::Object(entry));
        at += size;
    }
    Ok(())
}

/// Fills as much of `into` as there is to read.
fn read_up_to(from: &mut impl Read, into: &mut [u8]) -> usize {
    let mut got = 0;
    while got < into.len() {
        match from.read(&mut into[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

/// Reads every file of one family (`thumbcache` or `iconcache`), each
/// folder's pictures with that folder's index.
fn family(fields: &[&str], family: &str, sources: &[SourceFile], out: &mut Vec<Value>) {
    // Each folder's index, read first.
    let mut indexes: HashMap<String, HashMap<u64, Indexed>> = HashMap::new();
    let mut index_sources: HashMap<String, &SourceFile> = HashMap::new();
    for source in sources {
        let (folder, name) = split(&source.original_path);
        if !matches!(role(&name, family), Some(Role::Index)) {
            continue;
        }
        match bytes_of(source)
            .map_err(|e| e.to_string())
            .and_then(|d| index(&d))
        {
            Ok(read) => {
                indexes.insert(folder.clone(), read);
                index_sources.insert(folder, source);
            }
            Err(why) => out.push(failed(fields, source, "index", why)),
        }
    }

    let mut seen: HashMap<String, std::collections::HashSet<u64>> = HashMap::new();
    for source in sources {
        let (folder, name) = split(&source.original_path);
        let Some(Role::Size(size_name)) = role(&name, family) else {
            continue;
        };
        let before = out.len();
        if let Err(why) = pictures(fields, source, &size_name, indexes.get(&folder), out) {
            let mut entry = blank(fields, source, "picture");
            entry.insert("size_name".into(), json!(size_name));
            entry.insert("error".into(), json!(why));
            out.push(Value::Object(entry));
        }
        let ids = seen.entry(folder).or_default();
        for entry in &out[before..] {
            if let Some(id) = entry["cache_id"]
                .as_str()
                .and_then(|id| u64::from_str_radix(id, 16).ok())
            {
                ids.insert(id);
            }
        }
    }

    // Identifiers an index has with no picture left in any file.
    let mut folders: Vec<&String> = indexes.keys().collect();
    folders.sort();
    for folder in folders {
        let source = index_sources[folder];
        let none = std::collections::HashSet::new();
        let have = seen.get(folder).unwrap_or(&none);
        let mut gone: Vec<(&u64, &Indexed)> = indexes[folder]
            .iter()
            .filter(|(id, _)| !have.contains(id))
            .collect();
        gone.sort_by_key(|(id, _)| **id);
        for (id, listed) in gone {
            let mut entry = blank(fields, source, "index");
            entry.insert("cache_version".into(), json!(CURRENT));
            entry.insert("cache_id".into(), json!(format!("{id:016x}")));
            entry.insert("indexed".into(), json!(true));
            entry.insert(
                "index_flags".into(),
                json!(format!("{:016x}", listed.flags)),
            );
            out.push(Value::Object(entry));
        }
    }
}

/// Reads the paths out of `IconCache.db`.
fn locations(source: &SourceFile, out: &mut Vec<Value>) {
    let data = match bytes_of(source) {
        Ok(data) => data,
        Err(e) => {
            out.push(failed(&ICON_FIELDS, source, "location", e.to_string()));
            return;
        }
    };
    let header = u32_at(&data, 0).unwrap_or(0) as usize;
    if data.get(4..8) != Some(b"Win4") || header < 8 || header > data.len() {
        out.push(failed(
            &ICON_FIELDS,
            source,
            "location",
            "not an icon cache: it does not begin as one".into(),
        ));
        return;
    }
    let version = u32_at(&data, 8);
    let mut at = header;
    let mut section = 0u32;
    // The first list marks each path and follows it with one number; the
    // lists after it have the path alone and twelve bytes after.
    'lists: while let Some(count) = u32_at(&data, at) {
        section += 1;
        at += 4;
        for _ in 0..count {
            let mut entry = blank(&ICON_FIELDS, source, "location");
            entry.insert("cache_version".into(), json!(version));
            entry.insert("section".into(), json!(section));
            entry.insert("offset".into(), json!(at));
            match location(&data, at, section == 1, &mut entry) {
                Some(next) => {
                    out.push(Value::Object(entry));
                    at = next;
                }
                None => {
                    entry.insert(
                        "error".into(),
                        json!("the list stops making sense here; the rest of the file is not read"),
                    );
                    out.push(Value::Object(entry));
                    break 'lists;
                }
            }
        }
    }
}

/// Reads one path at `at`, and gives where the next begins.
fn location(data: &[u8], at: usize, first: bool, entry: &mut Map<String, Value>) -> Option<usize> {
    let mut at = at;
    let mut kind = 1;
    if first {
        let flags = u16_at(data, at)?;
        entry.insert("entry_flags".into(), json!(format!("{flags:04x}")));
        kind = flags & 0x0F;
        at += 2;
    }
    let length = u16_at(data, at)? as usize;
    at += 2;
    match kind {
        1 => {
            let text = data.get(at..at.checked_add(length * 2)?)?;
            entry.insert("path".into(), json!(wide(text)));
            at += length * 2;
            if first {
                let length = u16_at(data, at)? as usize;
                let text = data.get(at + 2..(at + 2).checked_add(length * 2)?)?;
                entry.insert("path_written".into(), json!(wide(text)));
                at += 2 + length * 2;
            }
        }
        // A place that has no path of its own: the steps to it instead,
        // after an empty word and before a two-byte mark.
        2 => {
            let list = data.get(at + 2..(at + 2).checked_add(length)?)?;
            let (items, _) = shellitem::parse_list(list);
            if !items.is_empty() {
                entry.insert("path".into(), json!(shellitem::path(&items)));
            }
            at += 2 + length;
            let mark = data.get(at..at + 2)?;
            entry.insert(
                "trailer".into(),
                json!(format!("{:02x}{:02x}", mark[0], mark[1])),
            );
            return Some(at + 2);
        }
        _ => return None,
    }
    let number = u32_at(data, at)? as i32;
    entry.insert("icon_index".into(), json!(number));
    at += 4;
    if !first {
        let rest = data.get(at..at + 8)?;
        entry.insert(
            "trailer".into(),
            json!(rest[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()),
        );
        entry.insert("image_slot".into(), json!(u32_at(rest, 4)));
        at += 8;
    }
    Some(at)
}

impl Parser for ThumbnailCache {
    fn artifact_id(&self) -> &'static str {
        "thumbnail_cache"
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn fields(&self) -> &'static [&'static str] {
        &PICTURE_FIELDS
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut out = Vec::new();
        family(&PICTURE_FIELDS, "thumbcache", sources, &mut out);
        Ok(out)
    }
}

impl Parser for IconCache {
    fn artifact_id(&self) -> &'static str {
        "icon_cache"
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn fields(&self) -> &'static [&'static str] {
        &ICON_FIELDS
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut out = Vec::new();
        for source in sources {
            if split(&source.original_path).1 == "iconcache.db" {
                locations(source, &mut out);
            }
        }
        family(&ICON_FIELDS, "iconcache", sources, &mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    const FOLDER: &str = r"C:\Users\ada\AppData\Local\Microsoft\Windows\Explorer";

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// One record as current Windows writes it.
    fn record(id: u64, width: u32, height: u32, picture: &[u8]) -> Vec<u8> {
        let name = utf16(&format!("{id:016x}"));
        let padding = 2u32;
        let size = 56 + name.len() as u32 + padding + picture.len() as u32;
        let mut out = b"CMMM".to_vec();
        out.extend(size.to_le_bytes());
        out.extend(id.to_le_bytes());
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(padding.to_le_bytes());
        out.extend((picture.len() as u32).to_le_bytes());
        out.extend(width.to_le_bytes());
        out.extend(height.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0x1111u64.to_le_bytes());
        out.extend(0x2222u64.to_le_bytes());
        out.extend(name);
        out.extend([0u8; 2]);
        out.extend(picture);
        out
    }

    /// A cache file of the current version: its records, then the free
    /// space Windows leaves after them. Gives where each record begins.
    fn cache(kind: u32, records: &[Vec<u8>]) -> (Vec<u8>, Vec<u32>) {
        let mut body: Vec<u8> = Vec::new();
        let mut places = Vec::new();
        for record in records {
            places.push(24 + body.len() as u32);
            body.extend(record);
        }
        let free = 24 + body.len() as u32;
        let mut out = b"CMMM".to_vec();
        out.extend(CURRENT.to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(24u32.to_le_bytes());
        out.extend(free.to_le_bytes());
        out.extend(body);
        // The free space is a record too, with no picture.
        out.extend(b"CMMM");
        out.extend(120u32.to_le_bytes());
        out.extend([0u8; 112]);
        (out, places)
    }

    /// An identifier, its flags, and where it is in which sizes' files.
    type Listed<'a> = (u64, u64, &'a [(usize, u32)]);

    fn index_file(entries: &[Listed]) -> Vec<u8> {
        let mut out = vec![0x0C, 0x00, 0x30, 0x20];
        out.extend(b"IMMM");
        out.extend(CURRENT.to_le_bytes());
        out.resize(INDEX_HEADER, 0);
        // An unused place first, as a real index has many.
        out.extend([0u8; INDEX_ENTRY]);
        for (id, flags, places) in entries {
            out.extend(id.to_le_bytes());
            out.extend(flags.to_le_bytes());
            let mut slots = [-1i32; SLOTS];
            for (slot, place) in *places {
                slots[*slot] = *place as i32;
            }
            for slot in slots {
                out.extend(slot.to_le_bytes());
            }
        }
        out
    }

    fn at(name: &str, bytes: Vec<u8>) -> SourceFile {
        let mut source = SourceFile::from_bytes(format!(r"{FOLDER}\{name}"), bytes);
        source.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        source.modified = Some(1_700_000_000_000);
        source
    }

    #[test]
    fn each_picture_is_an_entry_and_the_index_says_which_are_still_pointed_at() {
        let png = b"\x89PNG\r\n\x1a\nnot really a picture";
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3];
        let (file, places) = cache(
            4,
            &[
                record(0xAAAA_0000_0000_0001, 256, 144, png),
                record(0xAAAA_0000_0000_0002, 200, 256, &jpeg),
                record(0xAAAA_0000_0000_0003, 256, 256, &[]),
                record(0xAAAA_0000_0000_0001, 256, 144, b"BM an older drawing"),
            ],
        );
        let index = index_file(&[
            (
                0xAAAA_0000_0000_0001,
                0x8000_0000_0000_0000,
                &[(4, places[0])],
            ),
            (0xAAAA_0000_0000_0003, 0, &[(4, places[2])]),
            (0xBBBB_0000_0000_0009, 0x4E060, &[]),
        ]);
        let sources = [
            at("thumbcache_256.db", file),
            at("thumbcache_idx.db", index),
            at(
                "thumbcache_1920.db",
                b"CMMM\x20\0\0\0\x07\0\0\0\0\0\0\0\x18\0\0\0\x18\0\0\0".to_vec(),
            ),
            // Another family's file is not this artifact's.
            at("iconcache_16.db", cache(0, &[record(7, 16, 16, b"BM")]).0),
        ];
        let entries = ThumbnailCache.parse(&sources).unwrap();
        assert_declared_fields("thumbnail_cache", &PICTURE_FIELDS, &entries);
        assert_eq!(entries.len(), 5);

        let first = &entries[0];
        assert_eq!(first["record"], "picture");
        assert_eq!(first["username"], "ada");
        assert_eq!(first["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(first["file_modified"], 1_700_000_000_000i64);
        assert_eq!(first["cache_version"], 32);
        assert_eq!(first["size_name"], "256");
        assert_eq!(first["offset"], 24);
        assert_eq!(first["cache_id"], "aaaa000000000001");
        assert_eq!(first["name"], "aaaa000000000001");
        assert_eq!(first["width"], 256);
        assert_eq!(first["height"], 144);
        assert_eq!(first["data_size"], png.len());
        assert_eq!(first["image_type"], "png");
        assert_eq!(
            first["data_sha256"],
            forensickle_core::hash::hash_reader(&png[..]).unwrap().0
        );
        assert_eq!(first["data_checksum"], "0000000000001111");
        assert_eq!(first["header_checksum"], "0000000000002222");
        assert_eq!(first["indexed"], true);
        assert_eq!(first["index_flags"], "8000000000000000");

        // The index does not know the second at all.
        assert_eq!(entries[1]["image_type"], "jpeg");
        assert_eq!(entries[1]["indexed"], false);
        assert!(entries[1]["index_flags"].is_null());

        // An identifier held at this size with nothing drawn.
        assert_eq!(entries[2]["data_size"], 0);
        assert!(entries[2]["image_type"].is_null());
        assert!(entries[2]["data_sha256"].is_null());
        assert_eq!(entries[2]["indexed"], true);

        // The index knows the identifier but points at the newer record.
        assert_eq!(entries[3]["cache_id"], "aaaa000000000001");
        assert_eq!(entries[3]["image_type"], "bmp");
        assert_eq!(entries[3]["indexed"], false);
        assert_eq!(entries[3]["index_flags"], "8000000000000000");

        // What the index has with no picture left.
        let gone = &entries[4];
        assert_eq!(gone["record"], "index");
        assert_eq!(gone["cache_id"], "bbbb000000000009");
        assert_eq!(gone["index_flags"], "000000000004e060");
        assert!(gone["source"]
            .as_str()
            .unwrap()
            .ends_with("thumbcache_idx.db"));
        assert!(gone["size_name"].is_null());
    }

    #[test]
    fn pictures_are_read_without_an_index_and_in_the_older_layout() {
        // No index: nothing is said of being pointed at.
        let (file, _) = cache(3, &[record(5, 96, 96, b"BM....")]);
        let entries = ThumbnailCache
            .parse(&[at("thumbcache_96.db", file)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["indexed"].is_null());
        assert!(entries[0]["error"].is_null());

        // The layout of the version before width and height were kept.
        let name = utf16("0000000000000005");
        let picture = b"\x89PNG....";
        let mut old = b"CMMM".to_vec();
        old.extend(0x15u32.to_le_bytes());
        old.extend(1u32.to_le_bytes());
        old.extend(24u32.to_le_bytes());
        let free = 24 + 48 + name.len() as u32 + picture.len() as u32;
        old.extend(free.to_le_bytes());
        old.extend(1u32.to_le_bytes());
        old.extend(b"CMMM");
        old.extend((free - 24).to_le_bytes());
        old.extend(5u64.to_le_bytes());
        old.extend((name.len() as u32).to_le_bytes());
        old.extend(0u32.to_le_bytes());
        old.extend((picture.len() as u32).to_le_bytes());
        old.extend(0u32.to_le_bytes());
        old.extend(0x33u64.to_le_bytes());
        old.extend(0x44u64.to_le_bytes());
        old.extend(name);
        old.extend(picture);
        let entries = ThumbnailCache
            .parse(&[at("thumbcache_96.db", old)])
            .unwrap();
        assert_declared_fields("thumbnail_cache", &PICTURE_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry["cache_version"], 0x15);
        assert_eq!(entry["cache_id"], "0000000000000005");
        assert_eq!(entry["name"], "0000000000000005");
        assert!(entry["width"].is_null());
        assert_eq!(entry["data_size"], picture.len());
        assert_eq!(entry["image_type"], "png");
        assert_eq!(entry["data_checksum"], "0000000000000033");
        assert_eq!(entry["header_checksum"], "0000000000000044");
        assert!(entry["error"].is_null());
    }

    /// An `IconCache.db` with a path of each kind in each list.
    fn legacy() -> Vec<u8> {
        let mut out = 72u32.to_le_bytes().to_vec();
        out.extend(b"Win4");
        out.extend(0x0507u32.to_le_bytes());
        out.resize(72, 0);

        let counted = |text: &str| {
            let mut bytes = (text.encode_utf16().count() as u16).to_le_bytes().to_vec();
            bytes.extend(utf16(text));
            bytes
        };
        // The first list: a library's icon by number, then a place given
        // by its steps.
        out.extend(2u32.to_le_bytes());
        out.extend(0x81u16.to_le_bytes());
        out.extend(counted(r"c:\tools\viewer\viewer.dll"));
        out.extend(counted(r"C:\Tools\Viewer\Viewer.dll"));
        out.extend((-90i32).to_le_bytes());
        let steps = shellitem::build::list(&[
            shellitem::build::this_pc(),
            shellitem::build::drive('E'),
            shellitem::build::entry(false, "SETUP.EXE", "setup.exe", 4096, 7),
        ]);
        out.extend(0x42u16.to_le_bytes());
        out.extend((steps.len() as u16).to_le_bytes());
        out.extend([0u8; 2]);
        out.extend(&steps);
        out.extend([0x02, 0x80]);
        // The lists after it.
        out.extend(1u32.to_le_bytes());
        out.extend(counted(r"c:\users\ada\desktop\viewer.lnk"));
        out.extend([0x94, 0x26, 0xAF, 0x06, 0x00, 0x02, 0x02, 0x00]);
        out.extend(52u32.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(counted(r"e:\portable\cleaner.exe"));
        out.extend((-2i32).to_le_bytes());
        out.extend([0x00, 0x00, 0x06, 0x00]);
        out.extend(150u32.to_le_bytes());
        out
    }

    #[test]
    fn the_older_file_gives_each_path_an_icon_was_shown_for() {
        let mut source =
            SourceFile::from_bytes(r"C:\Users\ada\AppData\Local\IconCache.db", legacy());
        source.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        let (icons, _) = cache(0, &[record(7, 16, 16, b"BM an icon")]);
        let entries = IconCache
            .parse(&[
                source,
                at("iconcache_16.db", icons),
                at("thumbcache_16.db", vec![]),
            ])
            .unwrap();
        assert_declared_fields("icon_cache", &ICON_FIELDS, &entries);
        assert_eq!(entries.len(), 5);

        let library = &entries[0];
        assert_eq!(library["record"], "location");
        assert_eq!(library["username"], "ada");
        assert_eq!(library["cache_version"], 0x0507);
        assert_eq!(library["section"], 1);
        assert_eq!(library["offset"], 76);
        assert_eq!(library["entry_flags"], "0081");
        assert_eq!(library["path"], r"c:\tools\viewer\viewer.dll");
        assert_eq!(library["path_written"], r"C:\Tools\Viewer\Viewer.dll");
        assert_eq!(library["icon_index"], -90);
        assert!(library["image_slot"].is_null());

        let steps = &entries[1];
        assert_eq!(steps["entry_flags"], "0042");
        assert_eq!(steps["path"], r"E:\setup.exe");
        assert!(steps["path_written"].is_null());
        assert!(steps["icon_index"].is_null());
        assert_eq!(steps["trailer"], "0280");

        let shortcut = &entries[2];
        assert_eq!(shortcut["section"], 2);
        assert_eq!(shortcut["path"], r"c:\users\ada\desktop\viewer.lnk");
        assert!(shortcut["entry_flags"].is_null());
        assert_eq!(shortcut["icon_index"], 0x06AF_2694);
        assert_eq!(shortcut["trailer"], "00020200");
        assert_eq!(shortcut["image_slot"], 52);

        let program = &entries[3];
        assert_eq!(program["section"], 3);
        assert_eq!(program["path"], r"e:\portable\cleaner.exe");
        assert_eq!(program["icon_index"], -2);
        assert_eq!(program["image_slot"], 150);

        let icon = &entries[4];
        assert_eq!(icon["record"], "picture");
        assert_eq!(icon["size_name"], "16");
        assert_eq!(icon["image_type"], "bmp");
        assert!(icon["path"].is_null());
    }

    #[test]
    fn damage_is_said_and_never_a_panic() {
        // Not what they are named.
        let entries = ThumbnailCache
            .parse(&[
                at("thumbcache_32.db", b"something else entirely".to_vec()),
                at("thumbcache_idx.db", b"nor is this an index".to_vec()),
            ])
            .unwrap();
        assert_declared_fields("thumbnail_cache", &PICTURE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["error"].is_string()));

        // An index of another version is passed over, and the pictures read.
        let mut other = index_file(&[]);
        other[8] = 0x15;
        let (file, _) = cache(1, &[record(5, 32, 32, b"BM....")]);
        let entries = ThumbnailCache
            .parse(&[
                at("thumbcache_32.db", file.clone()),
                at("thumbcache_idx.db", other),
            ])
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0]["error"].as_str().unwrap().contains("version 21"));
        assert_eq!(entries[1]["record"], "picture");
        assert!(entries[1]["indexed"].is_null());

        // A record whose sizes run past the file.
        let mut long = file.clone();
        long[24 + 24..24 + 28].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        let entries = ThumbnailCache
            .parse(&[at("thumbcache_32.db", long)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("sizes"));

        // Cut anywhere, and with any byte changed.
        let index = index_file(&[(5, 0, &[(1, 24)])]);
        for cut in 0..file.len() {
            let _ = ThumbnailCache.parse(&[
                at("thumbcache_32.db", file[..cut].to_vec()),
                at("thumbcache_idx.db", index[..cut.min(index.len())].to_vec()),
            ]);
        }
        for place in 0..80 {
            let mut changed = file.clone();
            changed[place] ^= 0xFF;
            let _ = ThumbnailCache.parse(&[at("thumbcache_32.db", changed)]);
        }
        let whole = legacy();
        for cut in 0..whole.len() {
            let source = SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\IconCache.db",
                whole[..cut].to_vec(),
            );
            let entries = IconCache.parse(&[source]).unwrap();
            assert_declared_fields("icon_cache", &ICON_FIELDS, &entries);
        }
        for place in 0..whole.len() {
            let mut changed = whole.clone();
            changed[place] ^= 0xFF;
            let source =
                SourceFile::from_bytes(r"C:\Users\ada\AppData\Local\IconCache.db", changed);
            let _ = IconCache.parse(&[source]);
        }
    }

    /// Reads a real folder of cache files, for looking at by hand: set
    /// FK_THUMBS to the folder. Prints counts, not the entries.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(folder) = std::env::var("FK_THUMBS") else {
            return;
        };
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let shown = if name.eq_ignore_ascii_case("IconCache.db") {
                format!(r"C:\Users\ada\AppData\Local\{name}")
            } else {
                format!(r"{FOLDER}\{name}")
            };
            sources.push(SourceFile::new(shown, entry.path()));
        }
        for (name, entries) in [
            ("thumbnail_cache", ThumbnailCache.parse(&sources).unwrap()),
            ("icon_cache", IconCache.parse(&sources).unwrap()),
        ] {
            let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
            for entry in &entries {
                let key = format!(
                    "{} {} {} indexed={} error={}",
                    entry["record"].as_str().unwrap_or("-"),
                    entry["size_name"].as_str().unwrap_or("-"),
                    entry["image_type"].as_str().unwrap_or("-"),
                    entry["indexed"],
                    entry["error"].is_string(),
                );
                *counts.entry(key).or_default() += 1;
            }
            println!("{name}: {} entries", entries.len());
            for (key, count) in counts {
                println!("  {count:>7}  {key}");
            }
        }
    }
}
