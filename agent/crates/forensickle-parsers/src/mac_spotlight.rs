//! The Spotlight store: what the system's search knows of every file.
//!
//! Spotlight keeps, for each volume, an index of the files on it in
//! `/.Spotlight-V100/Store-V2/<identifier>/store.db`, and for each
//! person an index of what their programs gave it (messages, notes,
//! pages visited and the like) under
//! `~/Library/Metadata/CoreSpotlight/`. An item is a file, or a thing
//! a program described, with the attributes Spotlight was told of it:
//! its name, kind and size, when it was made, changed, added and last
//! opened, how often it was opened and on which days, where it was
//! downloaded from. The index is kept apart from the files, so an item
//! may outlast the file it is of. `.store.db` beside the store is the
//! copy from before the store was last written out, and is read too.
//!
//! The store is a run of blocks, each compressed with LZ4. An item
//! names its attributes by number; the names, and the lists some values
//! stand for, are in the `dbStr-*.map` files beside the store, without
//! which it cannot be read. The layout is as Yogesh Khatri worked it
//! out and published it with mac_apt. Stores of the older layout, which
//! keep the names inside the store, are said to be so and not read.
//!
//! `spotlight_store`: one entry for each item.
//!   source              the store it is in
//!   store               `volume` for a volume's store, `user` for a
//!                       person's
//!   item_id             for a file, its number on the volume (inode)
//!   parent_id           the folder it is in, the same way
//!   path                for a file, worked out from the folders above
//!                       it as far as the store has them; it begins
//!                       with `/` only where the chain reaches the top
//!   flags, store_item_id
//!   last_updated        when Spotlight last wrote the item, UTC epoch ms
//!   name, display_name, content_type, kind
//!   size, physical_size
//!   created, modified, changed, added, last_used, downloaded
//!                       UTC epoch ms
//!   use_count, used_dates   how often it was opened, and on which days
//!   where_froms         the addresses it was downloaded from
//!   values              the item's other attributes by Spotlight's own
//!                       names. Left out are the ones that only repeat
//!                       a date in parts (its year, month, weekday and
//!                       so on) or rank it for searching
//!   error               a store that could not be read, or an item
//!                       that could be read only in part
//!
//! The summary counts the stores and the items.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::plist::mac_time;
use crate::{ParseError, Parser, SourceFile};

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "store",
    "item_id",
    "parent_id",
    "path",
    "flags",
    "store_item_id",
    "last_updated",
    "name",
    "display_name",
    "content_type",
    "kind",
    "size",
    "physical_size",
    "created",
    "modified",
    "changed",
    "added",
    "last_used",
    "downloaded",
    "use_count",
    "used_dates",
    "where_froms",
    "values",
    "error",
];

/// The attributes given fields of their own.
const NAMED: [(&str, &str); 15] = [
    ("_kMDItemFileName", "name"),
    ("kMDItemDisplayName", "display_name"),
    ("kMDItemContentType", "content_type"),
    ("kMDItemKind", "kind"),
    ("kMDItemLogicalSize", "size"),
    ("kMDItemPhysicalSize", "physical_size"),
    ("kMDItemContentCreationDate", "created"),
    ("kMDItemContentModificationDate", "modified"),
    ("_kMDItemContentChangeDate", "changed"),
    ("kMDItemDateAdded", "added"),
    ("kMDItemLastUsedDate", "last_used"),
    ("kMDItemDownloadedDate", "downloaded"),
    ("kMDItemUseCount", "use_count"),
    ("kMDItemUsedDates", "used_dates"),
    ("kMDItemWhereFroms", "where_froms"),
];

/// The most items a folder chain is followed through.
const DEEPEST: usize = 256;
/// The most a block may come to once its compression is undone.
const LARGEST_BLOCK: usize = 256 << 20;

/// Whether an attribute only repeats another in parts or for ranking.
fn derived(name: &str) -> bool {
    name.ends_with("_Ranking")
        || [
            "Year",
            "Month",
            "Day",
            "Hour",
            "Weekday",
            "WeekdayOrdinal",
            "WeekOfYear",
            "WeekOfMonth",
        ]
        .iter()
        .any(|part| name.ends_with(part) && name.contains("Date"))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// A number of the store's own kind: the first byte's high bits say
/// how many bytes follow, most significant first.
fn number(data: &[u8], at: &mut usize) -> Option<u64> {
    let first = *data.get(*at)?;
    let (extra, top) = match first {
        0x00..=0x7f => (0, u64::from(first)),
        0x80..=0xbf => (1, u64::from(first - 0x80)),
        0xc0..=0xdf => (2, u64::from(first - 0xc0)),
        0xe0..=0xef => (3, u64::from(first - 0xe0)),
        0xf0..=0xf7 => (4, u64::from(first - 0xf0)),
        0xf8..=0xfb => (5, 0),
        0xfc | 0xfd => (6, 0),
        0xfe => (7, 0),
        0xff => (8, 0),
    };
    let rest = data.get(*at + 1..*at + 1 + extra)?;
    *at += 1 + extra;
    Some(
        rest.iter()
            .fold(top, |sum, byte| (sum << 8) | u64::from(*byte)),
    )
}

/// A number seven bits to a byte, least significant first.
fn small(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut sum = 0u64;
    for place in 0..10 {
        let byte = *data.get(*at)?;
        *at += 1;
        sum |= u64::from(byte & 0x7f) << (7 * place);
        if byte & 0x80 == 0 {
            return Some(sum);
        }
    }
    None
}

/// LZ4, with what was decoded before it there to be copied from.
fn lz4(block: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut at = 0usize;
    let more = |at: &mut usize, length: &mut usize| -> Option<()> {
        loop {
            let byte = *block.get(*at)?;
            *at += 1;
            *length += usize::from(byte);
            if byte != 255 {
                return Some(());
            }
        }
    };
    while at < block.len() {
        let token = block[at];
        at += 1;
        let mut literal = usize::from(token >> 4);
        if literal == 15 {
            more(&mut at, &mut literal)?;
        }
        out.extend_from_slice(block.get(at..at.checked_add(literal)?)?);
        at += literal;
        if at >= block.len() {
            break;
        }
        let back = usize::from(u16::from_le_bytes(block.get(at..at + 2)?.try_into().ok()?));
        at += 2;
        let mut length = usize::from(token & 15);
        if length == 15 {
            more(&mut at, &mut length)?;
        }
        length += 4;
        if back == 0 || back > out.len() || out.len() + length > LARGEST_BLOCK {
            return None;
        }
        let from = out.len() - back;
        for index in 0..length {
            out.push(out[from + index]);
        }
    }
    Some(())
}

/// What a block holds, with its compression undone.
fn unpacked(block: &[u8]) -> Result<Vec<u8>, String> {
    if block.get(..4) != Some(b"2pbd") {
        return Err("a block does not begin as one".into());
    }
    let logical = u32_at(block, 8).ok_or("a block is cut short")? as usize;
    let kind = u32_at(block, 12).ok_or("a block is cut short")?;
    if kind & 0xff != 0x09 {
        return Err(format!("a block of items is of another kind ({kind:#x})"));
    }
    if kind & 0x1000 == 0 {
        return Err(format!(
            "a block is compressed in a way that is not read ({kind:#x})"
        ));
    }
    let end = logical.min(block.len());
    let mut out = Vec::new();
    let mut at = 20usize;
    while at + 4 <= end {
        match &block[at..at + 4] {
            b"bv41" => {
                let packed = u32_at(block, at + 8).ok_or("a block is cut short")? as usize;
                let body = block
                    .get(at + 12..at + 12 + packed)
                    .ok_or("a block is cut short")?;
                lz4(body, &mut out).ok_or("a block's LZ4 could not be decoded")?;
                at += 12 + packed;
            }
            b"bv4-" => {
                let size = u32_at(block, at + 4).ok_or("a block is cut short")? as usize;
                out.extend_from_slice(
                    block
                        .get(at + 8..at + 8 + size)
                        .ok_or("a block is cut short")?,
                );
                at += 8 + size;
            }
            // `bv4$` ends the run; nothing but filling follows it.
            _ => break,
        }
    }
    Ok(out)
}

/// The places a map's offsets file gives, each with its number.
fn offsets(file: &[u8]) -> Vec<(u32, usize)> {
    let mut found = Vec::new();
    for (index, at) in (4..file.len().saturating_sub(3)).step_by(4).enumerate() {
        match u32_at(file, at) {
            None | Some(0) => break,
            // One is the mark of an entry that was removed.
            Some(1) => {}
            Some(place) => found.push((index as u32 + 1, place as usize)),
        }
    }
    found
}

/// What an attribute is: its name, and how its value is written.
struct Attribute {
    name: String,
    kind: u8,
    value: u8,
}

/// The names beside a store, by which its items are read.
#[derive(Default)]
struct Names {
    attributes: HashMap<u32, Attribute>,
    categories: HashMap<u32, Vec<u8>>,
    lists: HashMap<u32, Vec<i32>>,
    kinds: HashMap<u32, Vec<i32>>,
}

fn text_to_nul(data: &[u8]) -> &[u8] {
    &data[..data
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(data.len())]
}

impl Names {
    fn read(maps: &HashMap<String, Vec<u8>>) -> Result<Names, String> {
        let part = |number: u8, kind: &str| -> Result<&Vec<u8>, String> {
            let name = format!("dbStr-{number}.map.{kind}");
            maps.get(&name).ok_or_else(|| {
                format!("{name} is not beside the store, and it cannot be read without it")
            })
        };
        let mut names = Names::default();
        let data = part(1, "data")?;
        for (index, place) in offsets(part(1, "offsets")?) {
            let mut at = place;
            let Some(size) = number(data, &mut at) else {
                continue;
            };
            let Some(entry) = data
                .get(at..(at + size as usize).min(data.len()))
                .filter(|entry| entry.len() > 2)
            else {
                continue;
            };
            let name = String::from_utf8_lossy(text_to_nul(&entry[2..])).into_owned();
            names.attributes.insert(
                index,
                Attribute {
                    name,
                    value: entry[0],
                    kind: entry[1],
                },
            );
        }
        let data = part(2, "data")?;
        for (index, place) in offsets(part(2, "offsets")?) {
            let mut at = place;
            let Some(size) = number(data, &mut at) else {
                continue;
            };
            if let Some(entry) = data.get(at..(at + size as usize).min(data.len())) {
                names.categories.insert(index, text_to_nul(entry).to_vec());
            }
        }
        for (map, extra) in [(4u8, 0usize), (5, 1)] {
            let data = part(map, "data")?;
            for (index, place) in offsets(part(map, "offsets")?) {
                let mut at = place;
                if small(data, &mut at).is_none() {
                    continue;
                }
                let Some(size) = number(data, &mut at) else {
                    continue;
                };
                at += extra;
                let Some(body) = data.get(at..at + (size as usize / 4) * 4) else {
                    continue;
                };
                let ids = body
                    .chunks_exact(4)
                    .map(|four| i32::from_le_bytes(four.try_into().unwrap_or_default()))
                    .collect();
                if map == 4 {
                    &mut names.lists
                } else {
                    &mut names.kinds
                }
                .insert(index, ids);
            }
        }
        Ok(names)
    }

    /// A category's text, without the mark of the language it is in.
    fn category(&self, id: i32) -> Option<String> {
        let raw = self.categories.get(&u32::try_from(id).ok()?)?;
        let end = raw
            .windows(2)
            .position(|pair| pair == [0x16, 0x02])
            .unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }
}

/// Text, without the mark of the language it is in that may end it.
fn plain(raw: &[u8]) -> String {
    let end = raw
        .windows(2)
        .position(|pair| pair == [0x16, 0x02])
        .unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn date(data: &[u8], at: &mut usize) -> Option<Value> {
    let seconds = f64::from_le_bytes(data.get(*at..*at + 8)?.try_into().ok()?);
    *at += 8;
    Some(json!(mac_time(seconds)))
}

/// One or many of a thing, as the attribute says.
fn one_or_many(many: bool, mut values: Vec<Value>) -> Value {
    if many {
        Value::Array(values)
    } else if values.len() == 1 {
        values.remove(0)
    } else if values.is_empty() {
        Value::Null
    } else {
        Value::Array(values)
    }
}

/// An attribute's value, read from an item. `None` where the item ends
/// short or the value is of a kind that is not known.
fn value_of(names: &Names, attribute: &Attribute, data: &[u8], at: &mut usize) -> Option<Value> {
    let many = attribute.kind & 2 == 2;
    Some(match attribute.value {
        0 | 2 => json!(number(data, at)?),
        6 if many => json!([number(data, at)?, number(data, at)?]),
        6 => json!(number(data, at)?),
        7 if many => {
            let count = (number(data, at)? as i64 >> 3).clamp(0, data.len() as i64);
            let mut values = Vec::new();
            for _ in 0..count {
                values.push(json!(number(data, at)? as i64));
            }
            Value::Array(values)
        }
        7 => json!(number(data, at)? as i64),
        8 if many => {
            let mut values = Vec::new();
            for _ in 0..4 {
                values.push(json!(number(data, at)?));
            }
            Value::Array(values)
        }
        8 => json!(number(data, at)?),
        9 | 10 => {
            let width = if attribute.value == 9 { 4 } else { 8 };
            let count = if many {
                number(data, at)? as usize / width
            } else {
                1
            };
            let mut values = Vec::new();
            for _ in 0..count {
                let bytes = data.get(*at..*at + width)?;
                *at += width;
                values.push(if width == 4 {
                    json!(f32::from_le_bytes(bytes.try_into().ok()?))
                } else {
                    json!(f64::from_le_bytes(bytes.try_into().ok()?))
                });
            }
            one_or_many(many, values)
        }
        11 => {
            let size = number(data, at)? as usize;
            let all = data.get(*at..*at + size)?;
            *at += size;
            let texts = all
                .split(|byte| *byte == 0)
                .filter(|text| !text.is_empty())
                .map(|text| json!(plain(text)));
            one_or_many(many, texts.collect())
        }
        12 => {
            let count = if many {
                number(data, at)? as usize / 8
            } else {
                1
            };
            let mut values = Vec::new();
            for _ in 0..count {
                values.push(date(data, at)?);
            }
            one_or_many(many, values)
        }
        14 => {
            let size = number(data, at)? as usize;
            if attribute.kind & 0x80 == 0x80 {
                // Raw bytes, one fewer than the size written.
                let bytes = data.get(*at..*at + size.saturating_sub(1))?;
                *at += bytes.len();
                let mut hex: String = bytes
                    .iter()
                    .take(64)
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                if bytes.len() > 64 {
                    hex.push_str(&format!("... ({} bytes)", bytes.len()));
                }
                json!(hex)
            } else {
                let all = data.get(*at..*at + size)?;
                *at += size;
                if attribute.name == "kMDStoreUUID" {
                    json!(all
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>())
                } else {
                    let texts = all
                        .split(|byte| *byte == 0)
                        .filter(|text| !text.is_empty())
                        .map(|text| json!(plain(text)));
                    one_or_many(many, texts.collect())
                }
            }
        }
        15 => {
            let id = number(data, at)? as u32 as i32;
            if id < 0 {
                Value::Null
            } else if attribute.kind & 3 == 3 {
                // A kind, in each language it is known in: the first.
                let first = names
                    .kinds
                    .get(&(id as u32))
                    .and_then(|ids| ids.iter().find(|id| **id >= 0));
                json!(first.and_then(|id| names.category(*id)))
            } else if many {
                let ids = names.lists.get(&(id as u32));
                json!(ids.map(|ids| ids
                    .iter()
                    .filter_map(|id| names.category(*id))
                    .collect::<Vec<_>>()))
            } else {
                json!(names.category(id))
            }
        }
        _ => return None,
    })
}

/// What begins an item, before its attributes.
struct Head {
    id: u64,
    flags: u8,
    store_id: u64,
    parent: u64,
    updated: u64,
}

fn head(item: &[u8], at: &mut usize) -> Option<Head> {
    let id = number(item, at)?;
    let flags = *item.get(*at)?;
    *at += 1;
    Some(Head {
        id,
        flags,
        store_id: number(item, at)?,
        parent: number(item, at)?,
        updated: number(item, at)?,
    })
}

/// Gives each attribute of an item with its value. Returns why it
/// stopped early, where it did.
fn attributes(
    names: &Names,
    item: &[u8],
    at: &mut usize,
    each: &mut dyn FnMut(&Attribute, Value),
) -> Option<String> {
    let mut index = 0u32;
    while *at < item.len() {
        let skip = match number(item, at) {
            // Nothing follows but what was left there before.
            None | Some(0) | Some(0xffff_ffff) => return None,
            Some(skip) => skip,
        };
        index = index.wrapping_add(skip as u32);
        let Some(attribute) = names.attributes.get(&index) else {
            return Some(format!(
                "it names attribute {index}, which the store's names do not have"
            ));
        };
        match value_of(names, attribute, item, at) {
            Some(value) => each(attribute, value),
            None => return Some(format!("the value of {} could not be read", attribute.name)),
        }
    }
    None
}

/// The store's blocks of items, by where each begins.
fn blocks(store: &[u8]) -> Result<Vec<usize>, String> {
    if store.get(..4) == Some(b"7tsd") {
        return Err("a store of the older layout, which is not read".into());
    }
    if store.get(..4) != Some(b"8tsd") {
        return Err("not a Spotlight store".into());
    }
    if u32_at(store, 48) != Some(0) {
        return Err("a store that keeps its names inside it, a layout that is not read".into());
    }
    let header = u32_at(store, 36).ok_or("the store is cut short")? as usize;
    let size = u32_at(store, 40).ok_or("the store is cut short")? as usize;
    let first = store
        .get(header..header + size)
        .ok_or("the store's list of blocks is cut short")?;
    if !matches!(first.get(..4), Some(b"1mbd" | b"2mbd")) {
        return Err("the store's list of blocks does not begin as one".into());
    }
    let count = u32_at(first, 8).ok_or("the store's list of blocks is cut short")? as usize;
    Ok((0..count)
        .filter_map(|index| u32_at(first, 20 + 16 * index + 8))
        .map(|page| page as usize * 0x1000)
        .collect())
}

/// Runs over each item of a store. Returns how many blocks could not
/// be read, with why the first could not.
fn each_item(
    store: &[u8],
    each: &mut dyn FnMut(&[u8]) -> Result<(), ParseError>,
) -> Result<(u64, Option<String>), ParseError> {
    let mut failed = (0u64, None);
    let places = match blocks(store) {
        Ok(places) => places,
        Err(why) => return Ok((1, Some(why))),
    };
    for place in places {
        let size = u32_at(store, place + 4).unwrap_or(0) as usize;
        let block = store
            .get(place..(place + size.max(32)).min(store.len()))
            .unwrap_or_default();
        let items = match unpacked(block) {
            Ok(items) => items,
            Err(why) => {
                failed.0 += 1;
                failed.1.get_or_insert(why);
                continue;
            }
        };
        let mut at = 0usize;
        while let Some(size) = u32_at(&items, at) {
            let Some(item) = items.get(at + 4..at + 4 + size as usize) else {
                break;
            };
            each(item)?;
            at += 4 + size as usize;
        }
    }
    Ok(failed)
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

pub struct SpotlightStore;

impl SpotlightStore {
    fn store(source: &SourceFile, names: &Names, sink: &mut Sink<'_>) -> Result<u64, ParseError> {
        let bytes = bytes_of(source)?;
        let volume = source.original_path.contains(".Spotlight-V");
        // A file's place is the names of the folders above it, which
        // are items too: read first, for all of them.
        let mut tree: HashMap<u64, (u64, String)> = HashMap::new();
        if volume {
            each_item(&bytes, &mut |item| {
                let mut at = 0;
                let Some(head) = head(item, &mut at) else {
                    return Ok(());
                };
                let mut name = None;
                attributes(names, item, &mut at, &mut |attribute, value| {
                    if attribute.name == "_kMDItemFileName" {
                        name = value.as_str().map(str::to_string);
                    }
                });
                if let Some(name) = name {
                    tree.insert(head.id, (head.parent, name));
                }
                Ok(())
            })?;
        }
        let path = |id: u64| -> Option<String> {
            let mut parts: Vec<&str> = Vec::new();
            let mut next = id;
            let mut rooted = false;
            for _ in 0..DEEPEST {
                // The volume's top folder is numbered two, and the
                // store need not have an item of it.
                if next == 2 {
                    rooted = true;
                    break;
                }
                let Some((parent, name)) = tree.get(&next) else {
                    break;
                };
                parts.push(name);
                next = *parent;
            }
            if parts.is_empty() {
                return rooted.then(|| "/".to_string());
            }
            parts.reverse();
            Some(format!(
                "{}{}",
                if rooted { "/" } else { "" },
                parts.join("/")
            ))
        };
        let mut count = 0u64;
        let (failed, why) = each_item(&bytes, &mut |item| {
            let mut entry = blank(source, FIELDS);
            entry.insert(
                "store".into(),
                json!(if volume { "volume" } else { "user" }),
            );
            let mut at = 0;
            let Some(head) = head(item, &mut at) else {
                entry.insert("error".into(), json!("an item is cut short"));
                count += 1;
                return sink(Value::Object(entry));
            };
            entry.insert("item_id".into(), json!(head.id as i64));
            entry.insert("parent_id".into(), json!(head.parent as i64));
            entry.insert("flags".into(), json!(head.flags));
            entry.insert("store_item_id".into(), json!(head.store_id));
            // Microseconds since the start of 1970.
            entry.insert(
                "last_updated".into(),
                json!((head.updated > 0).then_some(head.updated / 1000)),
            );
            let mut values = Map::new();
            let stopped = attributes(names, item, &mut at, &mut |attribute, value| match NAMED
                .iter()
                .find(|(name, _)| *name == attribute.name)
            {
                // A name may be given in several languages: the first
                // is the name, and the rest are kept with the others.
                Some((_, field)) if *field == "display_name" && value.is_array() => {
                    let first = value.get(0).cloned().unwrap_or(Value::Null);
                    entry.insert((*field).to_string(), first);
                    if value.as_array().is_some_and(|names| names.len() > 1) {
                        values.insert(attribute.name.clone(), value);
                    }
                }
                Some((_, field)) => {
                    entry.insert((*field).to_string(), value);
                }
                None if derived(&attribute.name) || value.is_null() => {}
                None => {
                    values.insert(attribute.name.clone(), value);
                }
            });
            if volume {
                entry.insert("path".into(), json!(path(head.id)));
            }
            if !values.is_empty() {
                entry.insert("values".into(), Value::Object(values));
            }
            if let Some(why) = stopped {
                entry.insert(
                    "error".into(),
                    json!(format!("the item was read only in part: {why}")),
                );
            }
            count += 1;
            sink(Value::Object(entry))
        })?;
        if failed > 0 {
            let mut entry = blank(source, FIELDS);
            let why = why.unwrap_or_default();
            entry.insert(
                "error".into(),
                json!(format!(
                    "{failed} of the store's blocks could not be read; the first: {why}"
                )),
            );
            sink(Value::Object(entry))?;
        }
        Ok(count)
    }
}

impl Parser for SpotlightStore {
    fn artifact_id(&self) -> &'static str {
        "spotlight_store"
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

    // A store is read by the names in the files beside it.
    fn together(&self) -> bool {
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
        let (mut stores, mut items) = (0u64, 0u64);
        for source in sources {
            let name = crate::mac_startup::file_name(&source.original_path);
            if name != "store.db" && name != ".store.db" {
                continue;
            }
            stores += 1;
            let folder = folder_of(&source.original_path);
            let mut maps = HashMap::new();
            for beside in sources
                .iter()
                .filter(|other| folder_of(&other.original_path) == folder)
            {
                let name = crate::mac_startup::file_name(&beside.original_path);
                if name.starts_with("dbStr-") {
                    maps.insert(name.to_string(), bytes_of(beside)?.to_vec());
                }
            }
            // The store says first whether it is one that can be read.
            let ready = blocks(&bytes_of(source)?).and_then(|_| Names::read(&maps));
            match ready {
                Ok(names) => items += Self::store(source, &names, sink)?,
                Err(why) => {
                    let mut entry = blank(source, FIELDS);
                    entry.insert("error".into(), json!(why));
                    sink(Value::Object(entry))?;
                }
            }
        }
        Ok(json!({ "stores": stores, "items": items }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A number as the store writes it.
    fn n(value: u64) -> Vec<u8> {
        match value {
            0..=0x7f => vec![value as u8],
            0x80..=0x3fff => vec![0x80 | (value >> 8) as u8, value as u8],
            0x4000..=0x1f_ffff => vec![0xc0 | (value >> 16) as u8, (value >> 8) as u8, value as u8],
            _ => {
                let mut out = vec![0xff];
                out.extend_from_slice(&value.to_be_bytes());
                out
            }
        }
    }

    /// A map's data and offsets, from its entries in order.
    fn map(entries: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let (mut data, mut places) = (vec![0u8; 8], vec![0u8; 4]);
        for entry in entries {
            places.extend_from_slice(&(data.len() as u32).to_le_bytes());
            data.extend_from_slice(entry);
        }
        places.extend_from_slice(&[0; 4]);
        (data, places)
    }

    fn attribute(value: u8, kind: u8, name: &str) -> Vec<u8> {
        let mut body = vec![value, kind];
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        [n(body.len() as u64), body].concat()
    }

    fn category(name: &[u8]) -> Vec<u8> {
        let mut body = name.to_vec();
        body.push(0);
        [n(body.len() as u64), body].concat()
    }

    fn list(ids: &[i32], extra: bool) -> Vec<u8> {
        let body: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
        let size = n(body.len() as u64);
        let mut out = vec![(size.len() + usize::from(extra) + body.len()) as u8];
        out.extend_from_slice(&size);
        if extra {
            out.push(0);
        }
        out.extend_from_slice(&body);
        out
    }

    fn item(id: u64, parent: u64, values: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut body = [
            n(id),
            vec![0x21],
            n(7),
            n(parent),
            vec![0xff],
            1_700_000_000_000_000u64.to_be_bytes().to_vec(),
        ]
        .concat();
        let mut last = 0;
        for (index, value) in values {
            body.extend_from_slice(&n(index - last));
            body.extend_from_slice(value);
            last = *index;
        }
        [(body.len() as u32).to_le_bytes().to_vec(), body].concat()
    }

    fn text(value: &str) -> Vec<u8> {
        let mut body = value.as_bytes().to_vec();
        body.push(0);
        [n(body.len() as u64), body].concat()
    }

    /// A store of one block, its items kept as they are (`bv4-`).
    fn store(items: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 0x1000];
        out[..4].copy_from_slice(b"8tsd");
        out[36..40].copy_from_slice(&0x1000u32.to_le_bytes());
        out[40..44].copy_from_slice(&0x1000u32.to_le_bytes());
        out[44..48].copy_from_slice(&0x4000u32.to_le_bytes());
        let mut first = vec![0u8; 0x1000];
        first[..4].copy_from_slice(b"2mbd");
        first[8..12].copy_from_slice(&1u32.to_le_bytes());
        first[28..32].copy_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&first);
        let mut block = b"2pbd".to_vec();
        let logical = 20 + 8 + items.len() + 4;
        for word in [0x4000u32, logical as u32, 0x1009, 0] {
            block.extend_from_slice(&word.to_le_bytes());
        }
        block.extend_from_slice(b"bv4-");
        block.extend_from_slice(&(items.len() as u32).to_le_bytes());
        block.extend_from_slice(items);
        block.extend_from_slice(b"bv4$");
        block.resize(0x4000, 0);
        out.extend_from_slice(&block);
        out
    }

    fn made(folder: &str) -> Vec<SourceFile> {
        let (names, name_places) = map(&[
            attribute(11, 0, "_kMDItemFileName"),
            attribute(12, 0, "kMDItemContentCreationDate"),
            attribute(7, 0, "kMDItemLogicalSize"),
            attribute(11, 2, "kMDItemWhereFroms"),
            attribute(15, 0x48, "kMDItemContentType"),
            attribute(15, 0x4a, "kMDItemContentTypeTree"),
            attribute(15, 0x83, "kMDItemKind"),
            attribute(7, 0, "_kMDItemContentCreationDateYear"),
            attribute(12, 2, "kMDItemUsedDates"),
            attribute(99, 0, "kMDItemOdd"),
            attribute(11, 2, "kMDItemDisplayName"),
        ]);
        let (categories, category_places) = map(&[
            category(b"public.plain-text"),
            category(b"public.text"),
            category(b"Plain Text\x16\x02en"),
        ]);
        let (lists, list_places) = map(&[list(&[1, 2], false)]);
        let (kinds, kind_places) = map(&[list(&[-1, 3], true)]);
        let when = 700_000_000.0f64.to_le_bytes().to_vec();
        let items = [
            item(2, 1, &[(1, text("/"))]),
            item(
                40,
                2,
                &[
                    (1, text("Users")),
                    (11, [n(18), b"Users\0Brukere\x16\x02nb\0".to_vec()].concat()),
                ],
            ),
            item(
                41,
                40,
                &[
                    (1, text("plan.txt")),
                    (2, when.clone()),
                    (3, n(5000)),
                    (
                        4,
                        [
                            n(50),
                            b"https://example.com/plan.txt\0https://example.com/\0".to_vec(),
                        ]
                        .concat(),
                    ),
                    (5, n(1)),
                    (6, n(1)),
                    (7, n(1)),
                    (8, n(2023)),
                    (9, [n(16), when.clone(), when.clone()].concat()),
                ],
            ),
            item(42, 999, &[(1, text("stray.txt")), (10, vec![1, 2, 3])]),
        ]
        .concat();
        let file =
            |name: &str, bytes: Vec<u8>| SourceFile::from_bytes(format!("{folder}/{name}"), bytes);
        vec![
            file("store.db", store(&items)),
            file("dbStr-1.map.data", names),
            file("dbStr-1.map.offsets", name_places),
            file("dbStr-2.map.data", categories),
            file("dbStr-2.map.offsets", category_places),
            file("dbStr-4.map.data", lists),
            file("dbStr-4.map.offsets", list_places),
            file("dbStr-5.map.data", kinds),
            file("dbStr-5.map.offsets", kind_places),
        ]
    }

    #[test]
    fn each_item_of_a_store_is_an_entry_with_its_path() {
        let sources = made("/System/Volumes/Data/.Spotlight-V100/Store-V2/AB-12");
        let entries = SpotlightStore.parse(&sources).unwrap();
        crate::assert_declared_fields("spotlight_store", SpotlightStore.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let file = &entries[2];
        assert_eq!(
            (&file["item_id"], &file["parent_id"], &file["store"]),
            (&json!(41), &json!(40), &json!("volume"))
        );
        assert_eq!(
            (&file["name"], &file["path"], &file["size"]),
            (&json!("plan.txt"), &json!("/Users/plan.txt"), &json!(5000))
        );
        assert_eq!(
            (&file["created"], &file["last_updated"]),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(1_700_000_000_000_i64)
            )
        );
        assert_eq!(
            file["where_froms"],
            json!(["https://example.com/plan.txt", "https://example.com/"])
        );
        assert_eq!(
            (&file["content_type"], &file["kind"]),
            (&json!("public.plain-text"), &json!("Plain Text"))
        );
        assert_eq!(
            file["used_dates"],
            json!([mac_time(700_000_000.0), mac_time(700_000_000.0)])
        );
        // The year of a date is left out; the type's tree is kept.
        assert_eq!(
            file["values"],
            json!({"kMDItemContentTypeTree": ["public.plain-text", "public.text"]})
        );
        assert_eq!(
            (&file["flags"], &file["store_item_id"], &file["error"]),
            (&json!(0x21), &json!(7), &Value::Null)
        );
        let stray = &entries[3];
        assert_eq!(
            (&stray["name"], &stray["path"]),
            (&json!("stray.txt"), &json!("stray.txt"))
        );
        assert!(stray["error"].as_str().unwrap().contains("kMDItemOdd"));
        assert_eq!(entries[1]["path"], json!("/Users"));
        assert_eq!(entries[1]["display_name"], json!("Users"));
        assert_eq!(
            entries[1]["values"],
            json!({"kMDItemDisplayName": ["Users", "Brukere"]})
        );
        assert_eq!(entries[0]["path"], json!("/"));
    }

    #[test]
    fn a_store_without_its_names_or_of_another_layout_is_said_to_be() {
        let mut sources =
            made("/Users/ada/Library/Metadata/CoreSpotlight/Priority/index.spotlightV3");
        let user = SpotlightStore.parse(&sources).unwrap();
        assert_eq!(
            (user.len(), &user[2]["store"], &user[2]["path"]),
            (4, &json!("user"), &Value::Null)
        );
        assert_eq!(user[2]["username"], json!("ada"));
        sources.truncate(1);
        sources.push(SourceFile::from_bytes(
            "/x/.store.db",
            b"7tsd and more".to_vec(),
        ));
        sources.push(SourceFile::from_bytes(
            "/y/store.db",
            b"something else".to_vec(),
        ));
        let entries = SpotlightStore.parse(&sources).unwrap();
        crate::assert_declared_fields("spotlight_store", SpotlightStore.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("dbStr-1.map.data"));
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("older layout"));
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .contains("not a Spotlight store"));
    }

    #[test]
    fn the_stores_numbers_and_lz4_are_read() {
        for value in [
            0u64,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            u64::MAX,
        ] {
            let bytes = n(value);
            let mut at = 0;
            assert_eq!((number(&bytes, &mut at), at), (Some(value), bytes.len()));
        }
        assert_eq!(number(&[0xf1, 0, 0, 0, 2], &mut 0), Some(0x1_0000_0002));
        assert_eq!(number(&[0x80], &mut 0), None);
        assert_eq!(small(&[0x81, 0x01], &mut 0), Some(129));
        // "abcd", then the four before it again and again: copied from
        // what an earlier part left.
        let mut out = b"abcd".to_vec();
        lz4(&[0x04, 4, 0], &mut out).unwrap();
        assert_eq!(out, b"abcdabcdabcd");
        assert!(lz4(&[0x04, 9, 0], &mut b"ab".to_vec()).is_none());
    }

    /// Reads the stores under the folder `FS_SPOTLIGHT` names and prints counts.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_SPOTLIGHT") else {
            return;
        };
        let place = std::env::var("FS_SPOTLIGHT_AS").unwrap_or_else(|_| folder.clone());
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|file| file.path().is_file())
            .map(|file| {
                SourceFile::from_bytes(
                    format!("{place}/{}", file.file_name().to_string_lossy()),
                    std::fs::read(file.path()).unwrap(),
                )
            })
            .collect();
        let mut filled: HashMap<String, u64> = HashMap::new();
        let mut keys: HashMap<String, u64> = HashMap::new();
        let (mut count, mut rooted, mut bytes) = (0u64, 0u64, 0u64);
        let mut errors: HashMap<String, u64> = HashMap::new();
        let summary = SpotlightStore
            .parse_each(&sources, &mut |entry| {
                count += 1;
                bytes += entry.to_string().len() as u64;
                for (field, value) in entry.as_object().unwrap() {
                    if !value.is_null() {
                        *filled.entry(field.clone()).or_default() += 1;
                    }
                }
                rooted += u64::from(
                    entry["path"]
                        .as_str()
                        .is_some_and(|path| path.starts_with('/')),
                );
                for key in entry["values"]
                    .as_object()
                    .into_iter()
                    .flat_map(|values| values.keys())
                {
                    *keys.entry(key.clone()).or_default() += 1;
                }
                if let Some(error) = entry["error"].as_str() {
                    *errors.entry(error.chars().take(90).collect()).or_default() += 1;
                }
                Ok(())
            })
            .unwrap();
        let mut filled: Vec<_> = filled.into_iter().collect();
        filled.sort();
        println!(
            "{summary} entries {count} rooted {rooted} json MB {}\n  {filled:?}",
            bytes >> 20
        );
        let mut keys: Vec<_> = keys.into_iter().map(|(key, count)| (count, key)).collect();
        keys.sort_by(|a, b| b.cmp(a));
        println!(
            "  {} other attributes; most common {:?}",
            keys.len(),
            &keys[..keys.len().min(12)]
        );
        let mut errors: Vec<_> = errors
            .into_iter()
            .map(|(error, count)| (count, error))
            .collect();
        errors.sort_by(|a, b| b.cmp(a));
        println!("  errors {:?}", &errors[..errors.len().min(6)]);
    }
}
