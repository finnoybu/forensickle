//! The Remote Desktop bitmap cache: pieces of what was on the screen of
//! machines this user connected to.
//!
//! So that it need not be sent the same picture twice, the Remote Desktop
//! client keeps the small tiles a remote screen is drawn from, in each
//! user's `Terminal Server Client\Cache`. They outlast the session: put
//! back together they show windows, text and commands as they were on the
//! machine connected to, which nothing else on the connecting machine
//! records.
//!
//! Current clients keep the tiles in `Cache0000.bin` and files numbered
//! after it; older ones in `bcache2.bmc`, `bcache22.bmc` and
//! `bcache24.bmc`. Both are a run of tiles, each with a short description
//! before its pixels.
//!
//! One entry for each tile. Entry fields:
//!   source, username, user_sid   the cache file, and whose profile it is in
//!   file_created, file_modified, file_accessed
//!                      the cache file's own times, UTC epoch ms: when a
//!                      session first and last wrote to it
//!   format             `bin` or `bmc`
//!   index              the tile's place in the file, from 0
//!   offset             where in the file its description begins
//!   key                the client's own mark for the tile, in hex
//!   width, height      in pixels
//!   bytes              how much of the file its pixels take
//!   blank              true if every pixel of it is the same
//!   error              why a file could not be read, or where it stops
//!                      making sense
//!
//! The tiles themselves are in the cache file, which is kept when the
//! profile asks for sources; they are described here, not drawn.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct RdpCache;

const FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "format",
    "index",
    "offset",
    "key",
    "width",
    "height",
    "bytes",
    "blank",
    "error",
];

fn blank(source: &SourceFile, format: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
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
    entry.insert("format".into(), json!(format));
    entry
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Reads the tiles of one cache file. `newer` is the `.bin` layout: a
/// short header, then for each tile a key, a width and a height, and four
/// bytes to a pixel. The older layout has no header, and each tile says
/// how many bytes its pixels take.
fn tiles(source: &SourceFile, newer: bool, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let data = bytes_of(source)?;
    let format = if newer { "bin" } else { "bmc" };
    let stopped = |reason: String| {
        let mut entry = blank(source, format);
        entry.insert("error".into(), json!(reason));
        Value::Object(entry)
    };
    if data.is_empty() {
        return Ok(());
    }
    let mut at = 0;
    if newer {
        if !data.starts_with(b"RDP8bmp\0") || data.len() < 12 {
            entries.push(stopped(
                "the file does not begin as a Remote Desktop cache does".to_string(),
            ));
            return Ok(());
        }
        at = 12;
    }
    let head = if newer { 12 } else { 20 };
    let mut index = 0u64;
    let mut found = Vec::new();
    while at + head <= data.len() {
        let (Some(width), Some(height)) = (u16_at(&data, at + 8), u16_at(&data, at + 10)) else {
            break;
        };
        let size = if newer {
            width * height * 4
        } else {
            u32_at(&data, at + 12).unwrap_or(0)
        };
        // A tile is small; anything else is not one, and neither is what
        // follows it.
        if width == 0 || height == 0 || width > 256 || height > 256 || size == 0 {
            if data[at..].iter().any(|b| *b != 0) {
                found.push(Err(format!(
                    "after tile {index} the file is not a tile where one should begin"
                )));
            }
            break;
        }
        let Some(pixels) = data.get(at + head..at + head + size) else {
            found.push(Err(format!("tile {index} runs past the end of the file")));
            break;
        };
        let mut entry = blank(source, format);
        entry.insert("index".into(), json!(index));
        entry.insert("offset".into(), json!(at));
        let key: String = data[at..at + 8]
            .iter()
            .rev()
            .map(|b| format!("{b:02x}"))
            .collect();
        entry.insert("key".into(), json!(key));
        entry.insert("width".into(), json!(width));
        entry.insert("height".into(), json!(height));
        entry.insert("bytes".into(), json!(size));
        let step = (size / (width * height)).max(1);
        let same = pixels
            .chunks(step)
            .all(|pixel| Some(pixel) == pixels.get(..step));
        entry.insert("blank".into(), json!(same));
        found.push(Ok(Value::Object(entry)));
        at += head + size;
        index += 1;
    }
    for tile in found {
        entries.push(tile.unwrap_or_else(&stopped));
    }
    Ok(())
}

impl Parser for RdpCache {
    fn artifact_id(&self) -> &'static str {
        "rdp_cache"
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
            let lower = source.original_path.to_ascii_lowercase();
            if lower.ends_with(".bin") {
                tiles(source, true, &mut entries)?;
            } else if lower.ends_with(".bmc") {
                tiles(source, false, &mut entries)?;
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = r"C:\Users\ada\AppData\Local\Microsoft\Terminal Server Client\Cache";

    fn tile(key: u64, width: u16, height: u16, pixels: &[u8]) -> Vec<u8> {
        let mut out = key.to_le_bytes().to_vec();
        out.extend(width.to_le_bytes());
        out.extend(height.to_le_bytes());
        out.extend(pixels);
        out
    }

    fn cache() -> Vec<u8> {
        let mut file = b"RDP8bmp\0".to_vec();
        file.extend(6u32.to_le_bytes());
        // A tile of one colour, and one with something on it.
        file.extend(tile(0x1122_3344_5566_7788, 64, 64, &[9u8; 64 * 64 * 4]));
        let mut drawn = vec![0u8; 64 * 32 * 4];
        drawn[400] = 0xFF;
        file.extend(tile(0xAABB, 64, 32, &drawn));
        file
    }

    #[test]
    fn each_tile_of_a_cache_is_an_entry_with_where_it_is_and_how_large() {
        let mut source = SourceFile::from_bytes(format!(r"{FOLDER}\Cache0000.bin"), cache());
        source.modified = Some(1_709_251_200_000);
        let entries = RdpCache.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 2);
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        for entry in &entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, declared);
            assert_eq!(entry["error"], Value::Null);
        }
        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["file_modified"], 1_709_251_200_000i64);
        assert_eq!(first["format"], "bin");
        assert_eq!((&first["index"], &first["offset"]), (&json!(0), &json!(12)));
        assert_eq!(first["key"], "1122334455667788");
        assert_eq!(
            (&first["width"], &first["height"]),
            (&json!(64), &json!(64))
        );
        assert_eq!(first["bytes"], 64 * 64 * 4);
        assert_eq!(first["blank"], true);
        let second = &entries[1];
        assert_eq!(second["offset"], 12 + 12 + 64 * 64 * 4);
        assert_eq!(second["key"], "000000000000aabb");
        assert_eq!(
            (&second["width"], &second["height"]),
            (&json!(64), &json!(32))
        );
        assert_eq!(second["blank"], false);
    }

    #[test]
    fn the_older_layout_is_read_and_damage_is_said_and_never_a_panic() {
        // Each tile says how many bytes its pixels take.
        let mut old = 0x77u64.to_le_bytes().to_vec();
        old.extend(64u16.to_le_bytes());
        old.extend(64u16.to_le_bytes());
        old.extend(8u32.to_le_bytes());
        old.extend(0u32.to_le_bytes());
        old.extend([1u8; 8]);
        let entries = RdpCache
            .parse(&[SourceFile::from_bytes(
                format!(r"{FOLDER}\bcache24.bmc"),
                old,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["format"], "bmc");
        assert_eq!(entries[0]["bytes"], 8);
        assert_eq!(entries[0]["key"], "0000000000000077");

        let empty = SourceFile::from_bytes(format!(r"{FOLDER}\bcache22.bmc"), Vec::new());
        let junk = SourceFile::from_bytes(
            format!(r"{FOLDER}\Cache0001.bin"),
            b"not a cache at all".to_vec(),
        );
        let other = SourceFile::from_bytes(format!(r"{FOLDER}\notes.txt"), b"x".to_vec());
        let entries = RdpCache.parse(&[empty, junk, other]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());

        let whole = cache();
        for end in (0..whole.len()).step_by(211) {
            let cut =
                SourceFile::from_bytes(format!(r"{FOLDER}\Cache0000.bin"), whole[..end].to_vec());
            let entries = RdpCache.parse(&[cut]).unwrap();
            // Cut inside a tile, the tiles before it are still given.
            assert!(entries.len() <= 3);
        }
        let mut wild = whole.clone();
        wild[12 + 8] = 0xFF;
        wild[12 + 9] = 0xFF;
        let entries = RdpCache
            .parse(&[SourceFile::from_bytes(
                format!(r"{FOLDER}\Cache0000.bin"),
                wild,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("after tile 0"));
    }
}
