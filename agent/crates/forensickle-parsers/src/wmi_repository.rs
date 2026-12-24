//! Permanent WMI event subscriptions, read from the repository's own
//! files and not through WMI.
//!
//! `wmi_persistence` asks the running system what subscriptions it has.
//! This reads the files WMI keeps them in, so it works on files taken
//! from a machine, shows what is there whatever the service would say,
//! and finds records that have been deleted and not yet written over.
//! What a filter, a consumer and a binding are is told in that module.
//!
//! # The files
//!
//! `OBJECTS.DATA` holds every class and object, `INDEX.BTR` says where
//! each one is, and `MAPPING1.MAP` to `MAPPING3.MAP` say which page of
//! each file is which. All three are in pages of 8,192 bytes. Numbers are
//! little-endian.
//!
//! The pages of the two files are not in order. A map file lists, for
//! each, which page of the file every numbered page is in, and WMI writes
//! a changed page somewhere new and then updates the map, so pages the
//! map no longer lists still hold what they held. There are three map
//! files, written in turn; the one with the highest number in its header
//! is the newest.
//!
//! The index is a tree of keys. A key is a path of names, each a kind and
//! a hash: `NS_<namespace>\CD_<class>` for a class's definition, and
//! `NS_<namespace>\CI_<class>\IL_<object>` for an object, ending in
//! `.<page>.<id>.<size>`, which is where the record is. A hash is the
//! SHA-256 of the name in capitals, as UTF-16. A page of objects starts
//! with a list of the records in it (id, where, size), and a record too
//! long for its page runs on into the pages numbered after it.
//!
//! An object's record does not name its properties. It starts with the
//! hash of its class's name and holds a value for each property in the
//! order the class and the classes it is derived from give, so the class
//! definitions are read first. A class's definition also gives the values
//! an object has where it gives none of its own. Classes every namespace
//! has, the subscription classes among them, are kept once under the name
//! `__SystemClass`.
//!
//! # What is looked for
//!
//! Every object, in every namespace, whose class is or is derived from
//! `__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding` or
//! `__TimerInstruction`. Then the whole of `OBJECTS.DATA` is searched for
//! the hash any such class's objects start with, and what is found
//! outside the records in use is read the same way: in a page the map no
//! longer lists, or in a listed page outside the records it lists. Such a
//! record is an older copy of an object, or one since deleted. It does
//! not say which namespace it was in.
//!
//! One entry for each filter, consumer, binding and timer, as
//! `wmi_persistence` gives them, bindings first. Entry fields:
//!   source             the `OBJECTS.DATA` it was read from
//!   in_use             true for an object the index lists; false for a
//!                      record found in space no longer in use
//!   found_in           `index`, `unused_page` or `unused_space`
//!   offset             where the record starts in `OBJECTS.DATA`
//!   copies             not in use: how many places the same record was
//!                      found in. The offset is the first
//!   matches_current    not in use: true when an object in use has the
//!                      same class and properties, so this is an old copy
//!                      of something still there; false when none has,
//!                      so it was deleted or has changed since
//!   written            when the object was last written
//!   record             `binding`, `filter`, `consumer` or `timer`
//!   namespace          where in WMI it is kept. Empty for a record not
//!                      in use, unless it matches one that is
//!   class              the object's class
//!   name               its name. A binding has none of its own
//!   creator_sid        the account that created it
//!   bound              `filter`, `consumer`: whether a binding uses it
//!   filter, filter_namespace     `binding`: the filter it joins
//!   consumer, consumer_class, consumer_namespace
//!                      `binding`: the consumer it joins
//!   query, query_language, event_namespace
//!                      the filter's question
//!   command_line, executable_path, working_directory
//!                      a command-line consumer: what it runs
//!   script_engine, script_text, script_file
//!                      a script consumer: the script, or its file
//!   properties         every property of the object. 64-bit numbers are
//!                      texts, as WMI gives them
//!   error              `binding`: what it joins that was not found.
//!                      Otherwise why a record, or the repository, could
//!                      not be read
//!
//! A binding in use is joined only to objects in use. One that is not in
//! use is joined to an object in use if there is one of the name, and
//! otherwise to one that is not.
//!
//! The layout is the one Windows Vista and later write. The older one,
//! with a different map and MD5 hashes, is reported as an error and not
//! read. Objects held inside a property are not read, and are empty.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::{ParseError, Parser, SourceFile};

pub struct WmiRepository;

const FIELDS: [&str; 29] = [
    "source",
    "in_use",
    "found_in",
    "offset",
    "copies",
    "matches_current",
    "written",
    "record",
    "namespace",
    "class",
    "name",
    "creator_sid",
    "bound",
    "filter",
    "filter_namespace",
    "consumer",
    "consumer_class",
    "consumer_namespace",
    "query",
    "query_language",
    "event_namespace",
    "command_line",
    "executable_path",
    "working_directory",
    "script_engine",
    "script_text",
    "script_file",
    "properties",
    "error",
];

const PAGE: usize = 0x2000;
/// What a map or an index page writes for "no page".
const NONE: u32 = 0xFFFF_FFFF;
/// An object's record starts with its class's hash: 64 characters, UTF-16.
const HASH_BYTES: usize = 128;
/// After the hash: two times, then the length of the rest.
const LENGTH_AT: usize = HASH_BYTES + 16;
/// The name classes shared by every namespace are kept under.
const SYSTEM: &str = "__SystemClass";
/// The classes a subscription is made of. An object is one of these or
/// of a class derived from one.
const BASES: [&str; 4] = [
    "__EventFilter",
    "__EventConsumer",
    "__FilterToConsumerBinding",
    "__TimerInstruction",
];

const INDEX: &str = "index";
const UNUSED_PAGE: &str = "unused_page";
const UNUSED_SPACE: &str = "unused_space";

type Read<T> = Result<T, String>;

fn bytes_at(data: &[u8], at: usize, length: usize) -> Read<&[u8]> {
    at.checked_add(length)
        .and_then(|end| data.get(at..end))
        .ok_or_else(|| "it ends before what it says it holds".to_string())
}

fn u16_at(data: &[u8], at: usize) -> Read<u16> {
    let bytes = bytes_at(data, at, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Read<u32> {
    let bytes = bytes_at(data, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Read<u64> {
    let bytes = bytes_at(data, at, 8)?;
    let mut eight = [0u8; 8];
    eight.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(eight))
}

/// A name as the index writes it: the SHA-256 of the name in capitals as
/// UTF-16, in capital hexadecimal.
fn name_hash(name: &str) -> String {
    let mut hasher = Sha256::new();
    for unit in name.to_uppercase().encode_utf16() {
        hasher.update(unit.to_le_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// A security identifier as Windows stores it, written the usual way.
pub fn sid_text(value: &Value) -> Option<String> {
    let bytes: Vec<u8> = value
        .as_array()?
        .iter()
        .map(|byte| byte.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect::<Option<_>>()?;
    let count = *bytes.get(1)? as usize;
    if bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |all, byte| (all << 8) | u64::from(*byte));
    let mut text = format!("S-{}-{authority}", bytes[0]);
    for index in 0..count {
        let at = 8 + index * 4;
        let part = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        text.push_str(&format!("-{part}"));
    }
    Some(text)
}

/// What a binding says it joins: `\\HOST\ROOT\subscription:Class.Name="x"`,
/// or without the machine and namespace when they are the binding's own.
/// As (namespace, class, name).
pub fn reference(text: &str) -> Option<(Option<String>, String, String)> {
    let (namespace, rest) = match text.split_once(':') {
        Some((before, rest)) if !before.contains('"') => {
            // `\\HOST\ROOT\x`: the namespace is what follows the machine.
            let namespace = before
                .strip_prefix(r"\\")
                .and_then(|after| after.split_once('\\'))
                .map_or(before, |(_, namespace)| namespace);
            (Some(namespace.to_string()), rest)
        }
        _ => (None, text),
    };
    let (class, key) = rest.split_once('.')?;
    let name = key.split_once('=')?.1.trim();
    let name = name
        .strip_prefix('"')
        .and_then(|n| n.strip_suffix('"'))
        .unwrap_or(name)
        .replace("\\\"", "\"")
        .replace("\\\\", "\\");
    Some((namespace, class.to_string(), name))
}

/// One of the two lists in a map file: which page of its file each
/// numbered page is in.
struct Mapping {
    pages: Vec<u32>,
    /// For the index, the number of the page its tree starts at, which
    /// the map keeps in its first entry.
    root: u32,
}

/// One list, starting at `at`, which is moved past it.
fn mapping(data: &[u8], at: &mut usize) -> Read<Mapping> {
    const ENTRY: usize = 24;
    if u32_at(data, *at) != Ok(0xABCD) {
        return Err("it does not start as a map does".into());
    }
    // A header of six numbers, an entry of six for each page, the pages
    // that are free, and a mark. An older Windows writes a shorter
    // header and shorter entries, and read as this layout its list does
    // not end at the mark.
    let start = *at;
    let read = (|| -> Read<(Mapping, usize)> {
        let count = u32_at(data, start + 20)? as usize;
        let entries = start + 24;
        let free_at = entries.saturating_add(count.saturating_mul(ENTRY));
        let free = u32_at(data, free_at)? as usize;
        let end = free_at
            .saturating_add(4)
            .saturating_add(free.saturating_mul(4));
        if u32_at(data, end)? != 0xDCBA {
            return Err(String::new());
        }
        let pages = (0..count)
            .map(|index| u32_at(data, entries + index * ENTRY))
            .collect::<Read<Vec<u32>>>()?;
        let root = if count == 0 {
            NONE
        } else {
            u32_at(data, entries + 12)?
        };
        Ok((Mapping { pages, root }, end + 4))
    })();
    let (mapping, end) =
        read.map_err(|_| "it is not in the layout Windows Vista and later write".to_string())?;
    *at = end;
    Ok(mapping)
}

/// A map file: its number, and the lists for the objects and the index.
fn maps(data: &[u8]) -> Read<(u32, Mapping, Mapping)> {
    let version = u32_at(data, 4)?;
    let mut at = 0;
    let objects = mapping(data, &mut at)?;
    let index = mapping(data, &mut at)?;
    Ok((version, objects, index))
}

/// The numbered page of a file, where the map lists it and the file has it.
fn page_of<'a>(file: &'a [u8], map: &Mapping, number: u32) -> Option<&'a [u8]> {
    let physical = *map.pages.get(number as usize)?;
    if physical == NONE {
        return None;
    }
    let start = (physical as usize).checked_mul(PAGE)?;
    file.get(start..start.checked_add(PAGE)?)
}

/// The keys of one page of the index, and the pages below it.
fn index_page(page: &[u8], keys: &mut Vec<String>, below: &mut Vec<u32>) -> Read<()> {
    if u32_at(page, 0)? != 0xACCC {
        return Err("it does not start as an index page does".into());
    }
    let count = u32_at(page, 16)? as usize;
    if count > PAGE / 4 {
        return Err("it says it holds more keys than fit".into());
    }
    // A number for each key, the pages below (one more than the keys),
    // where each key's parts are listed, the lists of parts, where each
    // text starts, and the texts.
    let children = 20 + count * 4;
    let offsets = children + (count + 1) * 4;
    let lists_length = u16_at(page, offsets + count * 2)? as usize;
    let lists = offsets + count * 2 + 2;
    let texts_count = u16_at(page, lists + lists_length * 2)? as usize;
    let starts = lists + lists_length * 2 + 2;
    let texts = starts + (texts_count + 1) * 2;
    for index in 0..=count {
        below.push(u32_at(page, children + index * 4)?);
    }
    for index in 0..count {
        let list = u16_at(page, offsets + index * 2)? as usize;
        let parts = u16_at(page, lists + list * 2)? as usize;
        if parts > 16 {
            return Err("a key has more parts than a key has".into());
        }
        let mut key = String::new();
        for part in 0..parts {
            let which = u16_at(page, lists + (list + 1 + part) * 2)? as usize;
            if which > texts_count {
                return Err("a key names a text the page does not have".into());
            }
            let start = texts + u16_at(page, starts + which * 2)? as usize;
            let rest = page
                .get(start..)
                .ok_or_else(|| "a key's text is outside the page".to_string())?;
            let end = rest
                .iter()
                .position(|byte| *byte == 0)
                .ok_or_else(|| "a key's text has no end".to_string())?;
            if part > 0 {
                key.push('\\');
            }
            key.push_str(&String::from_utf8_lossy(&rest[..end]));
        }
        keys.push(key);
    }
    Ok(())
}

/// Every key in the index, and how many of its pages could not be read.
fn index_keys(index: &[u8], map: &Mapping) -> (Vec<String>, usize) {
    let mut keys = Vec::new();
    let mut unread = 0;
    let mut seen = HashSet::new();
    let mut todo = vec![map.root];
    while let Some(number) = todo.pop() {
        if number == NONE || !seen.insert(number) {
            continue;
        }
        let read = page_of(index, map, number)
            .ok_or_else(|| "the page is not there".to_string())
            .and_then(|page| index_page(page, &mut keys, &mut todo));
        if read.is_err() {
            unread += 1;
        }
    }
    (keys, unread)
}

/// Where the index says a record is: `<hash>.<page>.<id>.<size>`, as the
/// hash and the rest.
#[derive(Clone, Copy)]
struct Location {
    page: u32,
    id: u32,
}

fn location(text: &str) -> Option<(&str, Location)> {
    let mut parts = text.split('.');
    let hash = parts.next()?;
    let page = parts.next()?.parse().ok()?;
    let id = parts.next()?.parse().ok()?;
    parts.next()?.parse::<u32>().ok()?;
    parts
        .next()
        .is_none()
        .then_some((hash, Location { page, id }))
}

/// The records a page of objects lists: id, where in the page, size.
fn listed(page: &[u8]) -> Vec<(u32, usize, usize)> {
    let mut records = Vec::new();
    for entry in page.chunks_exact(16) {
        if entry.iter().all(|byte| *byte == 0) {
            break;
        }
        let number = |at: usize| {
            u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]])
        };
        records.push((number(0), number(4) as usize, number(8) as usize));
    }
    records
}

/// A text as the repository keeps it: a byte saying how, then the
/// characters one byte each or as UTF-16, then an end mark.
fn text_at(data: &[u8], at: usize) -> Read<String> {
    let rest = data
        .get(at..)
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| "a text is outside what holds it".to_string())?;
    let no_end = || "a text has no end".to_string();
    if rest[0] == 0 {
        let end = rest[1..]
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(no_end)?;
        return Ok(rest[1..=end].iter().map(|byte| char::from(*byte)).collect());
    }
    let mut units = Vec::new();
    for pair in rest[1..].chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return Ok(String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }
    Err(no_end())
}

/// A name: a text, or with the top bit set one of the names WMI knows
/// by number and does not write out.
fn name_at(data: &[u8], named: u32) -> Read<String> {
    if named & 0x8000_0000 == 0 {
        return text_at(data, named as usize);
    }
    Ok(match named & 0x7FFF_FFFF {
        1 => "key".into(),
        3 => "read".into(),
        4 => "write".into(),
        5 => "volatile".into(),
        6 => "provider".into(),
        7 => "dynamic".into(),
        8 => "cimwin32".into(),
        9 => "DWORD".into(),
        10 => "CIMTYPE".into(),
        other => format!("#{other}"),
    })
}

/// How many bytes a property of this kind has among an object's values.
/// A text, a list or anything else of no fixed size is a number saying
/// where it is.
fn slot(kind: u32) -> Read<usize> {
    if kind & 0x2000 != 0 {
        return Ok(4);
    }
    Ok(match kind & 0xFF {
        0x10 | 0x11 => 1,
        0x02 | 0x12 | 0x0B | 0x67 => 2,
        0x03 | 0x13 | 0x04 | 0x08 | 0x0D | 0x65 | 0x66 => 4,
        0x05 | 0x14 | 0x15 => 8,
        other => {
            return Err(format!(
                "a property is of a kind ({other:#x}) that is not read"
            ))
        }
    })
}

/// One value of a kind, from its bytes among the values and the data
/// that texts and lists are kept in.
fn one(kind: u32, raw: &[u8], data: &[u8]) -> Read<Value> {
    let kind = kind & 0xFF;
    let raw = bytes_at(raw, 0, slot(kind)?)?;
    Ok(match kind {
        // A text, a date and time, and the path of another object.
        0x08 | 0x65 | 0x66 => json!(text_at(data, u32_at(raw, 0)? as usize)?),
        0x0B => json!(u16_at(raw, 0)? != 0),
        // An object held inside this one, which is not read.
        0x0D => Value::Null,
        0x10 => json!(raw[0] as i8),
        0x11 => json!(raw[0]),
        0x02 => json!(u16_at(raw, 0)? as i16),
        0x12 | 0x67 => json!(u16_at(raw, 0)?),
        0x03 => json!(u32_at(raw, 0)? as i32),
        0x13 => json!(u32_at(raw, 0)?),
        0x04 => json!(f64::from(f32::from_bits(u32_at(raw, 0)?))),
        0x05 => json!(f64::from_bits(u64_at(raw, 0)?)),
        // WMI hands 64-bit numbers on as texts.
        0x14 => json!((u64_at(raw, 0)? as i64).to_string()),
        _ => json!(u64_at(raw, 0)?.to_string()),
    })
}

fn value(kind: u32, raw: &[u8], data: &[u8]) -> Read<Value> {
    if kind & 0x2000 == 0 {
        return one(kind, raw, data);
    }
    // A list: a count, then the values one after another.
    let at = u32_at(raw, 0)? as usize;
    let count = u32_at(data, at)? as usize;
    let size = slot(kind & 0xFF)?;
    if count > data.len() {
        return Err("a list says it holds more than there is".into());
    }
    (0..count)
        .map(|index| one(kind, bytes_at(data, at + 4 + index * size, size)?, data))
        .collect::<Read<Vec<Value>>>()
        .map(Value::Array)
}

/// Past a list of qualifiers, which starts with its own length.
fn after_qualifiers(data: &[u8], at: usize) -> Read<usize> {
    let length = u32_at(data, at)? as usize;
    if length < 4 {
        return Err("a list of qualifiers is shorter than its own length".into());
    }
    bytes_at(data, at, length)?;
    Ok(at + length)
}

#[derive(Clone)]
struct Property {
    name: String,
    kind: u32,
    /// Which property it is, counted through the class and the classes
    /// it is derived from.
    index: usize,
    /// Where its bytes are among an object's values.
    offset: usize,
}

/// A class as its definition gives it: the properties it adds, and the
/// values an object has where it gives none.
struct Class {
    name: String,
    parent: String,
    defaults: Vec<u8>,
    data: Vec<u8>,
    properties: Vec<Property>,
}

fn class(record: &[u8]) -> Read<Class> {
    // The parent's name as UTF-16 with its length before it, a time, a
    // length and a byte.
    let length = u32_at(record, 0)? as usize;
    let parent: Vec<u16> = bytes_at(record, 4, length.saturating_mul(2))?
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut at = 4 + length * 2 + 8 + 4 + 1;
    let named = u32_at(record, at)?;
    let defaults_length = u32_at(record, at + 4)? as usize;
    // The parent's name again, with a length that counts itself.
    let parent_again = u32_at(record, at + 8)? as usize;
    if parent_again < 4 {
        return Err("a class's header is not laid out as one is".into());
    }
    at = after_qualifiers(record, (at + 8).saturating_add(parent_again))?;
    // For each property, where its name is and where the rest of it is.
    let count = u32_at(record, at)? as usize;
    let places = bytes_at(record, at + 4, count.saturating_mul(8))?;
    at += 4 + count * 8;
    let defaults = bytes_at(record, at, defaults_length)?.to_vec();
    at += defaults_length;
    let data_length = (u32_at(record, at)? & 0x7FFF_FFFF) as usize;
    let data = bytes_at(record, at + 4, data_length)?;
    let mut properties = Vec::with_capacity(count);
    for place in places.chunks_exact(8) {
        let about = u32_at(place, 4)? as usize;
        let kind = u32_at(data, about)?;
        slot(kind)?;
        properties.push(Property {
            name: name_at(data, u32_at(place, 0)?)?,
            kind,
            index: u16_at(data, about + 4)? as usize,
            offset: u32_at(data, about + 6)? as usize,
        });
    }
    Ok(Class {
        name: name_at(data, named)?,
        parent: String::from_utf16_lossy(&parent),
        defaults,
        data: data.to_vec(),
        properties,
    })
}

/// How an object of a class is laid out: the class and the classes it
/// is derived from, nearest first, and every property they give.
struct Layout {
    chain: Vec<Rc<Class>>,
    /// For each class of the chain, how many properties it has counting
    /// those of the classes it is derived from.
    counts: Vec<usize>,
    properties: Vec<Property>,
    /// The bytes saying, two bits a property, whether each has a value.
    states: usize,
    /// The bytes the values take.
    slots: usize,
    /// Which of the subscription classes it is or is derived from.
    base: Option<&'static str>,
}

fn state_bytes(properties: usize) -> usize {
    (properties * 2).div_ceil(8)
}

fn layout(chain: Vec<Rc<Class>>) -> Layout {
    // From the furthest class to the nearest, so that a class's own word
    // on a property replaces the one it took over.
    let mut properties: Vec<Property> = Vec::new();
    let mut counts = vec![0; chain.len()];
    for (depth, class) in chain.iter().enumerate().rev() {
        for property in &class.properties {
            let lower = property.name.to_lowercase();
            match properties
                .iter_mut()
                .find(|known| known.name.to_lowercase() == lower)
            {
                Some(known) => *known = property.clone(),
                None => properties.push(property.clone()),
            }
        }
        counts[depth] = properties.iter().map(|p| p.index + 1).max().unwrap_or(0);
    }
    properties.sort_by_key(|property| property.index);
    let slots = properties
        .iter()
        .map(|property| property.offset + slot(property.kind).unwrap_or(0))
        .max()
        .unwrap_or(0);
    let base = chain.iter().find_map(|class| {
        BASES
            .iter()
            .copied()
            .find(|base| base.eq_ignore_ascii_case(&class.name))
    });
    Layout {
        states: state_bytes(counts.first().copied().unwrap_or(0)),
        counts,
        properties,
        slots,
        base,
        chain,
    }
}

/// Two bits of a property's state: the second says the value is the
/// class's, the first that there is none.
fn state(states: &[u8], index: usize) -> Read<u8> {
    let byte = states
        .get(index / 4)
        .ok_or_else(|| "a property has no state".to_string())?;
    Ok((byte >> (2 * (index % 4))) & 3)
}

/// The value a class gives a property where an object gives none: the
/// nearest class's that has one of its own.
fn default(layout: &Layout, property: &Property) -> Read<Value> {
    for (depth, class) in layout.chain.iter().enumerate() {
        if property.index >= layout.counts[depth] {
            break;
        }
        let state = state(&class.defaults, property.index)?;
        if state & 2 != 0 {
            continue;
        }
        if state & 1 != 0 {
            break;
        }
        let at = state_bytes(layout.counts[depth]) + property.offset;
        let raw = bytes_at(&class.defaults, at, slot(property.kind)?)?;
        return value(property.kind, raw, &class.data);
    }
    Ok(Value::Null)
}

struct Instance {
    class: String,
    written: u64,
    properties: Map<String, Value>,
}

/// An object, from the whole of its record.
fn instance(layout: &Layout, record: &[u8]) -> Read<Instance> {
    let written = u64_at(record, HASH_BYTES)?;
    let length = u32_at(record, LENGTH_AT)? as usize;
    if LENGTH_AT.saturating_add(length) != record.len() {
        return Err("it is not as long as it says".into());
    }
    // The length, where the class's name is, and a byte.
    let mut at = LENGTH_AT + 4 + 4 + 1;
    let states = bytes_at(record, at, layout.states)?;
    at += layout.states;
    let slots = bytes_at(record, at, layout.slots)?;
    at = after_qualifiers(record, at + layout.slots)?;
    // A byte saying whether lists of qualifiers for single properties
    // follow.
    match bytes_at(record, at, 1)?[0] {
        1 => at += 1,
        2 => {
            let count = u32_at(record, at + 1)?;
            at += 5;
            for _ in 0..count {
                at = after_qualifiers(record, at)?;
            }
        }
        other => return Err(format!("a byte that is 1 or 2 is {other}")),
    }
    let data_length = u32_at(record, at)?;
    if data_length & 0x8000_0000 == 0 {
        return Err("its data does not start as data does".into());
    }
    let data = bytes_at(record, at + 4, (data_length & 0x7FFF_FFFF) as usize)?;
    if at + 4 + data.len() != record.len() {
        return Err("its data does not end where it does".into());
    }
    let mut properties = Map::new();
    for property in &layout.properties {
        let state = state(states, property.index)?;
        let read = if state & 2 != 0 {
            default(layout, property)?
        } else if state & 1 != 0 {
            Value::Null
        } else {
            let raw = bytes_at(slots, property.offset, slot(property.kind)?)?;
            value(property.kind, raw, data)?
        };
        properties.insert(property.name.clone(), read);
    }
    Ok(Instance {
        class: layout
            .chain
            .first()
            .map(|class| class.name.clone())
            .unwrap_or_default(),
        written,
        properties,
    })
}

/// The objects file with what the index says is in it.
struct Repository<'a> {
    objects: &'a [u8],
    map: Mapping,
    /// (namespace, class), both as hashes, to where the definition is.
    classes: HashMap<(String, String), Location>,
    /// Each object: its namespace and class as hashes, and where it is.
    instances: Vec<(String, String, Location)>,
    layouts: HashMap<(String, String), Result<Rc<Layout>, String>>,
    system: String,
}

impl<'a> Repository<'a> {
    fn new(objects: &'a [u8], map: Mapping, keys: &[String]) -> Self {
        let mut classes = HashMap::new();
        let mut instances = Vec::new();
        for key in keys {
            let parts: Vec<&str> = key.split('\\').collect();
            let Some(namespace) = parts[0].strip_prefix("NS_") else {
                continue;
            };
            match parts[1..] {
                [definition] => {
                    if let Some((hash, at)) = definition.strip_prefix("CD_").and_then(location) {
                        classes.insert((namespace.to_string(), hash.to_string()), at);
                    }
                }
                [class, object] => {
                    if let (Some(class), Some((_, at))) = (
                        class.strip_prefix("CI_"),
                        object.strip_prefix("IL_").and_then(location),
                    ) {
                        instances.push((namespace.to_string(), class.to_string(), at));
                    }
                }
                _ => {}
            }
        }
        Repository {
            objects,
            map,
            classes,
            instances,
            layouts: HashMap::new(),
            system: name_hash(SYSTEM),
        }
    }

    /// A record, and where it starts in the file.
    fn record(&self, at: Location) -> Read<(Cow<'a, [u8]>, usize)> {
        let gone = || "its page is not in the file".to_string();
        let physical = *self.map.pages.get(at.page as usize).ok_or_else(gone)? as usize;
        let page = page_of(self.objects, &self.map, at.page).ok_or_else(gone)?;
        let (_, offset, size) = listed(page)
            .into_iter()
            .find(|(id, _, _)| *id == at.id)
            .ok_or_else(|| "its page does not list it".to_string())?;
        if offset > PAGE || size > self.objects.len() {
            return Err("its page lists it where it cannot be".into());
        }
        let start = physical * PAGE + offset;
        if offset + size <= PAGE {
            return Ok((Cow::Borrowed(&page[offset..offset + size]), start));
        }
        // It runs on into the pages numbered after this one.
        let mut whole = page[offset..].to_vec();
        let mut number = at.page;
        while whole.len() < size {
            number = number.checked_add(1).ok_or_else(gone)?;
            let next = page_of(self.objects, &self.map, number).ok_or_else(gone)?;
            whole.extend_from_slice(&next[..(size - whole.len()).min(PAGE)]);
        }
        Ok((Cow::Owned(whole), start))
    }

    /// A class's definition: the namespace's own, or the one all share.
    fn class(&self, namespace: &str, hash: &str) -> Read<Class> {
        let at = [namespace, self.system.as_str()]
            .iter()
            .find_map(|namespace| self.classes.get(&(namespace.to_string(), hash.to_string())))
            .ok_or_else(|| "its class has no definition".to_string())?;
        class(&self.record(*at)?.0)
    }

    fn layout(&mut self, namespace: &str, hash: &str) -> Result<Rc<Layout>, String> {
        let key = (namespace.to_string(), hash.to_string());
        if let Some(known) = self.layouts.get(&key) {
            return known.clone();
        }
        let read = (|| -> Result<Rc<Layout>, String> {
            let mut chain = Vec::new();
            let mut hash = hash.to_string();
            loop {
                let class = Rc::new(self.class(namespace, &hash)?);
                let parent = class.parent.clone();
                chain.push(class);
                if parent.is_empty() {
                    break;
                }
                if chain.len() > 64 {
                    return Err("its class is derived from itself".to_string());
                }
                hash = name_hash(&parent);
            }
            Ok(Rc::new(layout(chain)))
        })();
        self.layouts.insert(key, read.clone());
        read
    }

    /// The name of each namespace by its hash, found by going down from
    /// `ROOT` through the objects that name the namespaces below each.
    fn namespaces(&mut self) -> HashMap<String, String> {
        let class = name_hash("__namespace");
        let mut names = HashMap::from([(name_hash("ROOT"), "ROOT".to_string())]);
        let mut todo = vec!["ROOT".to_string()];
        while let Some(parent) = todo.pop() {
            let hash = name_hash(&parent);
            let Ok(layout) = self.layout(&hash, &class) else {
                continue;
            };
            let below: Vec<Location> = self
                .instances
                .iter()
                .filter(|(namespace, of, _)| *namespace == hash && *of == class)
                .map(|(_, _, at)| *at)
                .collect();
            for at in below {
                let Ok(read) = self
                    .record(at)
                    .and_then(|(record, _)| instance(&layout, &record))
                else {
                    continue;
                };
                let Some(name) = text(&read.properties, "Name") else {
                    continue;
                };
                let child = format!("{parent}\\{name}");
                if names.insert(name_hash(&child), child.clone()).is_none() {
                    todo.push(child);
                }
            }
        }
        names
    }
}

/// One object of a subscription, or a record that should have been one.
struct Found {
    namespace: Option<String>,
    base: &'static str,
    class: String,
    written: Option<i64>,
    properties: Map<String, Value>,
    found_in: &'static str,
    offset: usize,
    copies: usize,
    matches_current: Option<bool>,
    error: Option<String>,
}

fn text(properties: &Map<String, Value>, name: &str) -> Option<String> {
    let text = properties.get(name)?.as_str()?;
    (!text.is_empty()).then(|| text.to_string())
}

/// The subscription objects the index lists.
fn in_use(repository: &mut Repository) -> Vec<Found> {
    let names = repository.namespaces();
    let mut found = Vec::new();
    for (namespace, class, at) in repository.instances.clone() {
        // An object whose class cannot be read cannot be told to be part
        // of a subscription, and is passed over.
        let Ok(layout) = repository.layout(&namespace, &class) else {
            continue;
        };
        let Some(base) = layout.base else {
            continue;
        };
        let mut object = Found {
            namespace: names.get(&namespace).cloned(),
            base,
            class: layout.chain[0].name.clone(),
            written: None,
            properties: Map::new(),
            found_in: INDEX,
            offset: 0,
            copies: 1,
            matches_current: None,
            error: None,
        };
        match repository.record(at) {
            Ok((record, offset)) => {
                object.offset = offset;
                match instance(&layout, &record) {
                    Ok(read) => {
                        object.written = crate::hive::filetime(read.written);
                        object.properties = read.properties;
                    }
                    Err(why) => object.error = Some(format!("the object could not be read: {why}")),
                }
            }
            Err(why) => object.error = Some(format!("the object could not be read: {why}")),
        }
        found.push(object);
    }
    found
}

/// Subscription objects in space no longer in use: every place in the
/// file a record of one of their classes starts, outside the records
/// the map and the pages list.
fn not_in_use(repository: &mut Repository, current: &[Found]) -> Vec<Found> {
    // The start of an object of each class to look for, and the ways the
    // class is laid out (one for each namespace that defines it).
    let mut wanted: HashMap<Vec<u8>, Vec<Rc<Layout>>> = HashMap::new();
    let defined: Vec<(String, String)> = repository.classes.keys().cloned().collect();
    for (namespace, class) in defined {
        if let Ok(layout) = repository.layout(&namespace, &class) {
            if layout.base.is_some() {
                let start = class.encode_utf16().flat_map(u16::to_le_bytes).collect();
                wanted.entry(start).or_default().push(layout);
            }
        }
    }

    // What is in use: in each page of the file the map lists, the
    // records it lists. A page a long record runs on into is in use as
    // far as the record goes.
    let mut used: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    let mut runs_on = 0usize;
    for (number, physical) in repository.map.pages.iter().enumerate() {
        if *physical == NONE {
            runs_on = runs_on.saturating_sub(PAGE);
            continue;
        }
        let records = used.entry(*physical as usize).or_default();
        if runs_on > 0 {
            records.push((0, runs_on.min(PAGE)));
            runs_on = runs_on.saturating_sub(PAGE);
            continue;
        }
        let Some(page) = page_of(repository.objects, &repository.map, number as u32) else {
            continue;
        };
        for (_, offset, size) in listed(page) {
            records.push((offset, size));
            runs_on = runs_on.max(offset.saturating_add(size).saturating_sub(PAGE));
        }
    }

    let objects = repository.objects;
    let mut found: Vec<Found> = Vec::new();
    let mut same: HashMap<String, usize> = HashMap::new();
    let last = objects.len().saturating_sub(LENGTH_AT + 4);
    for at in 0..last {
        // A hash is hexadecimal in UTF-16: most places are passed over on
        // their first two bytes.
        if objects[at + 1] != 0 || !objects[at].is_ascii_hexdigit() {
            continue;
        }
        let Some(layouts) = wanted.get(&objects[at..at + HASH_BYTES]) else {
            continue;
        };
        let within = at % PAGE;
        let found_in = match used.get(&(at / PAGE)) {
            Some(records) => {
                if records
                    .iter()
                    .any(|(start, size)| within >= *start && within - *start < *size)
                {
                    continue;
                }
                UNUSED_SPACE
            }
            None => UNUSED_PAGE,
        };
        let length = u32_at(objects, at + LENGTH_AT).unwrap_or(0) as usize;
        let read = bytes_at(objects, at, LENGTH_AT.saturating_add(length)).and_then(|record| {
            let mut last = Err("no layout".to_string());
            for layout in layouts {
                last = instance(layout, record).map(|read| (read, layout));
                if last.is_ok() {
                    break;
                }
            }
            last
        });
        let mut object = Found {
            namespace: None,
            base: layouts[0].base.unwrap_or(BASES[0]),
            class: layouts[0].chain[0].name.clone(),
            written: None,
            properties: Map::new(),
            found_in,
            offset: at,
            copies: 1,
            matches_current: None,
            error: None,
        };
        match read {
            Ok((read, layout)) => {
                object.base = layout.base.unwrap_or(object.base);
                object.class = read.class;
                object.written = crate::hive::filetime(read.written);
                object.properties = read.properties;
                let twin = current.iter().find(|other| {
                    other.error.is_none()
                        && other.class.eq_ignore_ascii_case(&object.class)
                        && other.properties == object.properties
                });
                object.matches_current = Some(twin.is_some());
                object.namespace = twin.and_then(|other| other.namespace.clone());
            }
            Err(why) => {
                object.error = Some(format!(
                    "a record of this class starts here and could not be read: {why}"
                ));
            }
        }
        // The same record in several old pages is told once.
        let key = format!(
            "{}\n{}\n{:?}\n{:?}",
            object.class.to_lowercase(),
            Value::Object(object.properties.clone()),
            object.written,
            object.error
        );
        match same.get(&key) {
            Some(first) => found[*first].copies += 1,
            None => {
                same.insert(key, found.len());
                found.push(object);
            }
        }
    }
    found
}

fn blank(source: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source));
    entry
}

fn failed(source: &str, why: String) -> Value {
    let mut entry = blank(source);
    entry.insert("error".into(), json!(why));
    Value::Object(entry)
}

/// What a filter asks, onto an entry.
fn asks(entry: &mut Map<String, Value>, filter: &Found) {
    for (field, property) in [
        ("query", "Query"),
        ("query_language", "QueryLanguage"),
        ("event_namespace", "EventNamespace"),
    ] {
        entry.insert(field.into(), json!(text(&filter.properties, property)));
    }
}

/// What a consumer does, onto an entry.
fn does(entry: &mut Map<String, Value>, consumer: &Found) {
    for (field, property) in [
        ("command_line", "CommandLineTemplate"),
        ("executable_path", "ExecutablePath"),
        ("working_directory", "WorkingDirectory"),
        ("script_engine", "ScriptingEngine"),
        ("script_text", "ScriptText"),
        ("script_file", "ScriptFileName"),
    ] {
        entry.insert(field.into(), json!(text(&consumer.properties, property)));
    }
}

fn entries(source: &str, found: &[Found]) -> Vec<Value> {
    let start = |record: &str, object: &Found| {
        let mut entry = blank(source);
        let current = object.found_in == INDEX;
        entry.insert("in_use".into(), json!(current));
        entry.insert("found_in".into(), json!(object.found_in));
        entry.insert("offset".into(), json!(object.offset));
        if !current {
            entry.insert("copies".into(), json!(object.copies));
            entry.insert("matches_current".into(), json!(object.matches_current));
        }
        entry.insert("written".into(), json!(object.written));
        entry.insert("record".into(), json!(record));
        entry.insert("namespace".into(), json!(object.namespace));
        entry.insert("class".into(), json!(object.class));
        entry.insert(
            "creator_sid".into(),
            json!(object.properties.get("CreatorSID").and_then(sid_text)),
        );
        if object.error.is_none() {
            let mut properties = object.properties.clone();
            properties.remove("CreatorSID");
            entry.insert("properties".into(), Value::Object(properties));
        }
        entry.insert("error".into(), json!(object.error));
        entry
    };

    // The object a binding joins: of the base class, the name and, for a
    // consumer, the class it gives, in the namespace it gives. A binding
    // in use is joined only to objects in use. For one that is not, an
    // object in use is taken before one that is not, and a namespace
    // that is not known is no bar.
    let joined =
        |binding: &Found, base: &str, class: Option<&str>, namespace: Option<&str>, name: &str| {
            let current = binding.found_in == INDEX;
            found
                .iter()
                .enumerate()
                .filter(|(_, other)| {
                    other.base == base
                        && other.error.is_none()
                        && (other.found_in == INDEX || !current)
                        && text(&other.properties, "Name")
                            .is_some_and(|n| n.to_lowercase() == name.to_lowercase())
                        && class.is_none_or(|c| other.class.to_lowercase() == c.to_lowercase())
                        && match (namespace, other.namespace.as_deref()) {
                            (Some(wanted), Some(has)) => {
                                wanted.to_lowercase() == has.to_lowercase()
                            }
                            _ => !current,
                        }
                })
                .min_by_key(|(_, other)| other.found_in != INDEX)
                .map(|(index, _)| index)
        };

    let mut used: HashSet<usize> = HashSet::new();
    let mut bindings = Vec::new();
    for object in found.iter().filter(|o| o.base == BASES[2]) {
        let mut entry = start("binding", object);
        let mut missing = Vec::new();
        if let Some((namespace, _, name)) =
            text(&object.properties, "Filter").and_then(|f| reference(&f))
        {
            let namespace = namespace.or_else(|| object.namespace.clone());
            match joined(object, BASES[0], None, namespace.as_deref(), &name) {
                Some(index) => {
                    asks(&mut entry, &found[index]);
                    used.insert(index);
                }
                None => missing.push("its filter"),
            }
            entry.insert("filter".into(), json!(name));
            entry.insert("filter_namespace".into(), json!(namespace));
        }
        if let Some((namespace, class, name)) =
            text(&object.properties, "Consumer").and_then(|c| reference(&c))
        {
            let namespace = namespace.or_else(|| object.namespace.clone());
            match joined(object, BASES[1], Some(&class), namespace.as_deref(), &name) {
                Some(index) => {
                    does(&mut entry, &found[index]);
                    used.insert(index);
                }
                None => missing.push("its consumer"),
            }
            entry.insert("consumer".into(), json!(name));
            entry.insert("consumer_class".into(), json!(class));
            entry.insert("consumer_namespace".into(), json!(namespace));
        }
        if object.error.is_none() && !missing.is_empty() {
            entry.insert(
                "error".into(),
                json!(format!("not found: {}", missing.join(", "))),
            );
        }
        bindings.push(Value::Object(entry));
    }

    let mut rest = Vec::new();
    for (index, object) in found.iter().enumerate() {
        let record = match object.base {
            "__EventFilter" => "filter",
            "__EventConsumer" => "consumer",
            "__TimerInstruction" => "timer",
            _ => continue,
        };
        let mut entry = start(record, object);
        entry.insert(
            "name".into(),
            json!(text(&object.properties, "Name").or_else(|| text(&object.properties, "TimerId"))),
        );
        match record {
            "filter" => asks(&mut entry, object),
            "consumer" => does(&mut entry, object),
            _ => {}
        }
        if record != "timer" && object.error.is_none() {
            entry.insert("bound".into(), json!(used.contains(&index)));
        }
        rest.push(Value::Object(entry));
    }
    bindings.extend(rest);
    bindings
}

/// A repository from its three kinds of file.
fn read(source: &str, objects: &[u8], index: &[u8], map_files: &[&[u8]]) -> Vec<Value> {
    // The newest map that can be read.
    let mut newest: Option<(u32, Mapping, Mapping)> = None;
    let mut why = "no map file was collected with it".to_string();
    for data in map_files {
        match maps(data) {
            Ok(read) => {
                if newest
                    .as_ref()
                    .is_none_or(|(version, _, _)| read.0 > *version)
                {
                    newest = Some(read);
                }
            }
            Err(reason) => why = format!("a map file could not be read: {reason}"),
        }
    }
    let Some((_, objects_map, index_map)) = newest else {
        return vec![failed(source, why)];
    };
    let (keys, unread) = index_keys(index, &index_map);
    let mut repository = Repository::new(objects, objects_map, &keys);
    let mut found = in_use(&mut repository);
    let old = not_in_use(&mut repository, &found);
    found.extend(old);
    let mut entries = entries(source, &found);
    if keys.is_empty() {
        entries.push(failed(source, "the index could not be read".into()));
    } else if unread > 0 {
        entries.push(failed(
            source,
            format!(
                "{unread} pages of the index could not be read; objects only they list are missing"
            ),
        ));
    }
    entries
}

impl Parser for WmiRepository {
    fn artifact_id(&self) -> &'static str {
        "wmi_repository"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // The files of one repository are the ones in one folder.
        #[derive(Default)]
        struct Folder<'s> {
            objects: Option<&'s SourceFile>,
            index: Option<&'s SourceFile>,
            maps: Vec<&'s SourceFile>,
        }
        let mut folders: BTreeMap<String, Folder> = BTreeMap::new();
        for source in sources {
            let (folder, name) = source
                .original_path
                .rsplit_once(['\\', '/'])
                .unwrap_or(("", &source.original_path));
            let name = name.to_ascii_uppercase();
            let files = folders.entry(folder.to_lowercase()).or_default();
            if name == "OBJECTS.DATA" {
                files.objects = Some(source);
            } else if name == "INDEX.BTR" {
                files.index = Some(source);
            } else if name.starts_with("MAPPING") && name.ends_with(".MAP") {
                files.maps.push(source);
            }
        }

        let mut entries = Vec::new();
        for files in folders.values() {
            let Some(objects) = files.objects else {
                if let Some(other) = files.index.or(files.maps.first().copied()) {
                    entries.push(failed(
                        &other.original_path,
                        "OBJECTS.DATA was not collected with it".into(),
                    ));
                }
                continue;
            };
            let source = objects.original_path.as_str();
            let Some(index) = files.index else {
                entries.push(failed(source, "INDEX.BTR was not collected with it".into()));
                continue;
            };
            fn whole(file: &SourceFile) -> Result<Cow<'_, [u8]>, String> {
                file.whole()
                    .map_err(|error| format!("{} could not be read: {error}", file.original_path))
            }
            let read_all = (|| -> Result<Vec<Value>, String> {
                let objects = whole(objects)?;
                let index = whole(index)?;
                let maps = files
                    .maps
                    .iter()
                    .map(|file| whole(file))
                    .collect::<Result<Vec<_>, String>>()?;
                let maps: Vec<&[u8]> = maps.iter().map(|data| data.as_ref()).collect();
                Ok(read(source, &objects, &index, &maps))
            })();
            match read_all {
                Ok(read) => entries.extend(read),
                Err(why) => entries.push(failed(source, why)),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: u32 = 0x08;
    const NUMBER: u32 = 0x13;
    const FLAG: u32 = 0x0B;
    const PATH: u32 = 0x66;
    const BYTES: u32 = 0x2011;

    /// A value for a made-up object or a class's default.
    #[derive(Clone)]
    enum V {
        Text(&'static str),
        /// A text kept as UTF-16.
        Wide(String),
        Long(String),
        Number(u32),
        Flag(bool),
        Bytes(Vec<u8>),
    }

    /// (name, parent, the properties it adds, the defaults it gives).
    type Made = (
        &'static str,
        &'static str,
        Vec<(&'static str, u32)>,
        Vec<(&'static str, V)>,
    );

    fn made() -> Vec<Made> {
        vec![
            ("__namespace", "", vec![("Name", TEXT)], vec![]),
            (
                "__EventFilter",
                "",
                vec![
                    ("Name", TEXT),
                    ("CreatorSID", BYTES),
                    ("Query", TEXT),
                    ("QueryLanguage", TEXT),
                    ("EventNamespace", TEXT),
                ],
                vec![("QueryLanguage", V::Text("WQL"))],
            ),
            (
                "__EventConsumer",
                "",
                vec![("CreatorSID", BYTES), ("MachineName", TEXT)],
                vec![("MachineName", V::Text("here"))],
            ),
            (
                "CommandLineEventConsumer",
                "__EventConsumer",
                vec![
                    ("Name", TEXT),
                    ("CommandLineTemplate", TEXT),
                    ("ExecutablePath", TEXT),
                    ("KillTimeout", NUMBER),
                ],
                vec![("KillTimeout", V::Number(7))],
            ),
            (
                "__FilterToConsumerBinding",
                "",
                vec![
                    ("Filter", PATH),
                    ("Consumer", PATH),
                    ("DeliverSynchronously", FLAG),
                ],
                vec![],
            ),
            ("__TimerInstruction", "", vec![("TimerId", TEXT)], vec![]),
            (
                "__IntervalTimerInstruction",
                "__TimerInstruction",
                vec![("IntervalBetweenEvents", NUMBER)],
                vec![],
            ),
        ]
    }

    /// Every property of a class, its parents' first: (name, kind, where
    /// among the values).
    fn laid_out(name: &str) -> Vec<(&'static str, u32, usize)> {
        let all = made();
        let class = all.iter().find(|c| c.0 == name).unwrap();
        let mut properties = if class.1.is_empty() {
            Vec::new()
        } else {
            laid_out(class.1)
        };
        let mut at = properties
            .last()
            .map_or(0, |(_, kind, at)| at + slot(*kind).unwrap());
        for (name, kind) in &class.2 {
            properties.push((*name, *kind, at));
            at += slot(*kind).unwrap();
        }
        properties
    }

    fn text_bytes(text: &str) -> Vec<u8> {
        let mut bytes = vec![0];
        bytes.extend(text.bytes());
        bytes.push(0);
        bytes
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A value's bytes among the values, with what it adds to the data.
    fn put(value: &V, data: &mut Vec<u8>) -> Vec<u8> {
        let at = (data.len() as u32).to_le_bytes().to_vec();
        match value {
            V::Text(text) => data.extend(text_bytes(text)),
            V::Long(text) => data.extend(text_bytes(text)),
            V::Wide(text) => {
                data.push(1);
                data.extend(wide(text));
                data.extend([0, 0]);
            }
            V::Bytes(bytes) => {
                data.extend((bytes.len() as u32).to_le_bytes());
                data.extend(bytes);
            }
            V::Number(number) => return number.to_le_bytes().to_vec(),
            V::Flag(flag) => return if *flag { vec![0xFF, 0xFF] } else { vec![0, 0] },
        }
        at
    }

    /// States and values for the properties of a layout: `given` has a
    /// value, and every other is left to `state`.
    fn values(
        layout: &[(&'static str, u32, usize)],
        given: &[(&'static str, V)],
        other: impl Fn(usize) -> u8,
        data: &mut Vec<u8>,
    ) -> Vec<u8> {
        let mut states = vec![0u8; state_bytes(layout.len())];
        let size = layout
            .last()
            .map_or(0, |(_, kind, at)| at + slot(*kind).unwrap());
        let mut slots = vec![0u8; size];
        for (index, (name, _, at)) in layout.iter().enumerate() {
            match given.iter().find(|(given, _)| given == name) {
                Some((_, value)) => {
                    let bytes = put(value, data);
                    slots[*at..*at + bytes.len()].copy_from_slice(&bytes);
                }
                None => states[index / 4] |= other(index) << (2 * (index % 4)),
            }
        }
        states.extend(slots);
        states
    }

    const CLASS_TIME: u64 = 133_500_000_000_000_000;

    fn class_record(name: &str) -> Vec<u8> {
        let all = made();
        let class = all.iter().find(|c| c.0 == name).unwrap();
        let layout = laid_out(name);
        let inherited = layout.len() - class.2.len();
        let mut data = text_bytes(name);
        let mut places = Vec::new();
        for (index, (property, kind, at)) in layout.iter().enumerate().skip(inherited) {
            places.extend((data.len() as u32).to_le_bytes());
            data.extend(text_bytes(property));
            places.extend((data.len() as u32).to_le_bytes());
            data.extend(kind.to_le_bytes());
            data.extend((index as u16).to_le_bytes());
            data.extend((*at as u32).to_le_bytes());
            data.extend(0u32.to_le_bytes());
            data.extend(4u32.to_le_bytes());
        }
        // A property of the class's own with no default has no value;
        // one it took over is left to the class it came from.
        let defaults = values(
            &layout,
            &class.3,
            |index| if index < inherited { 2 } else { 1 },
            &mut data,
        );

        let mut record = (class.1.chars().count() as u32).to_le_bytes().to_vec();
        record.extend(wide(class.1));
        record.extend(CLASS_TIME.to_le_bytes());
        record.extend(0u32.to_le_bytes());
        record.push(0);
        record.extend(0u32.to_le_bytes());
        record.extend((defaults.len() as u32).to_le_bytes());
        if class.1.is_empty() {
            record.extend(4u32.to_le_bytes());
        } else {
            let again = text_bytes(class.1);
            record.extend((again.len() as u32 + 8).to_le_bytes());
            record.extend(&again);
            record.extend((again.len() as u32).to_le_bytes());
        }
        record.extend(4u32.to_le_bytes());
        record.extend((class.2.len() as u32).to_le_bytes());
        record.extend(places);
        record.extend(defaults);
        record.extend((data.len() as u32 | 0x8000_0000).to_le_bytes());
        record.extend(data);
        // The class's methods: none.
        record.extend([0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]);
        record
    }

    /// 2024-01-15 12:00:00 UTC.
    const WRITTEN: u64 = 133_497_936_000_000_000;

    fn object_record(class: &str, given: &[(&'static str, V)]) -> Vec<u8> {
        let mut data = text_bytes(class);
        // What is not given is left to the class.
        let body = values(&laid_out(class), given, |_| 3, &mut data);
        let mut rest = 0u32.to_le_bytes().to_vec();
        rest.push(0);
        rest.extend(body);
        rest.extend(4u32.to_le_bytes());
        rest.push(1);
        rest.extend((data.len() as u32 | 0x8000_0000).to_le_bytes());
        rest.extend(data);
        let mut record = wide(&name_hash(class));
        record.extend(WRITTEN.to_le_bytes());
        record.extend(CLASS_TIME.to_le_bytes());
        record.extend((rest.len() as u32 + 4).to_le_bytes());
        record.extend(rest);
        record
    }

    /// The numbered pages of the objects file, and the keys that say
    /// where each record is.
    #[derive(Default)]
    struct Objects {
        pages: Vec<Vec<u8>>,
        keys: Vec<String>,
        next_id: u32,
    }

    impl Objects {
        /// A number the map has no page for.
        fn gap(&mut self) {
            self.pages.push(Vec::new());
        }

        /// One page holding these records, each under its key, and then
        /// `loose`, which the page does not list.
        fn page(&mut self, records: &[(String, Vec<u8>)], loose: &[u8]) {
            let number = self.pages.len();
            let mut list = Vec::new();
            let mut body: Vec<u8> = Vec::new();
            let start = (records.len() + 1) * 16;
            for (key, record) in records {
                self.next_id += 1;
                list.extend(self.next_id.to_le_bytes());
                list.extend(((start + body.len()) as u32).to_le_bytes());
                list.extend((record.len() as u32).to_le_bytes());
                list.extend(0u32.to_le_bytes());
                self.keys
                    .push(format!("{key}.{number}.{}.{}", self.next_id, record.len()));
                body.extend(record);
            }
            list.extend([0u8; 16]);
            list.extend(body);
            list.extend(loose);
            // A record too long for the page runs on into the next.
            for part in list.chunks(PAGE) {
                let mut page = part.to_vec();
                page.resize(PAGE, 0);
                self.pages.push(page);
            }
        }
    }

    fn class_key(class: &str) -> String {
        format!("NS_{}\\CD_{}", name_hash(SYSTEM), name_hash(class))
    }

    fn object_key(namespace: &str, class: &str, name: &str) -> String {
        format!(
            "NS_{}\\CI_{}\\IL_{}",
            name_hash(namespace),
            name_hash(class),
            name_hash(name)
        )
    }

    fn index_page_bytes(number: u32, keys: &[String], below: &[u32]) -> Vec<u8> {
        let mut texts: Vec<&str> = Vec::new();
        let mut lists: Vec<u16> = Vec::new();
        let mut offsets: Vec<u16> = Vec::new();
        for key in keys {
            offsets.push(lists.len() as u16);
            let parts: Vec<&str> = key.split('\\').collect();
            lists.push(parts.len() as u16);
            for part in parts {
                let which = texts.iter().position(|t| *t == part).unwrap_or_else(|| {
                    texts.push(part);
                    texts.len() - 1
                });
                lists.push(which as u16);
            }
        }
        let mut starts: Vec<u16> = Vec::new();
        let mut data = Vec::new();
        for text in &texts {
            starts.push(data.len() as u16);
            data.extend(text.bytes());
            data.push(0);
        }
        starts.push(data.len() as u16);

        let mut page = Vec::new();
        for number in [0xACCC, number, 0, 0, keys.len() as u32] {
            page.extend(number.to_le_bytes());
        }
        page.extend(vec![0u8; keys.len() * 4]);
        for child in below {
            page.extend(child.to_le_bytes());
        }
        for offset in &offsets {
            page.extend(offset.to_le_bytes());
        }
        page.extend((lists.len() as u16).to_le_bytes());
        for list in &lists {
            page.extend(list.to_le_bytes());
        }
        page.extend((texts.len() as u16).to_le_bytes());
        for start in &starts {
            page.extend(start.to_le_bytes());
        }
        page.extend(data);
        assert!(page.len() <= PAGE, "{} keys do not fit a page", keys.len());
        page.resize(PAGE, 0);
        page
    }

    fn list(pages: &[u32], root: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        for number in [0xABCD, 0, 0, 0, pages.len() as u32, pages.len() as u32] {
            bytes.extend(number.to_le_bytes());
        }
        for (index, page) in pages.iter().enumerate() {
            let used = if index == 0 { root } else { 0 };
            for number in [*page, 0, 0, used, 0, 0] {
                bytes.extend(number.to_le_bytes());
            }
        }
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(0xDCBAu32.to_le_bytes());
        bytes
    }

    fn map_file(version: u32, objects: &[u32], index: &[u32], root: u32) -> Vec<u8> {
        let mut file = list(objects, 0);
        file.extend(list(index, root));
        file.extend(0u32.to_le_bytes());
        file[4..8].copy_from_slice(&version.to_le_bytes());
        file
    }

    /// S-1-5-32-544 as Windows stores it.
    fn sid() -> V {
        V::Bytes(vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0])
    }

    const SUB: &str = r"ROOT\subscription";

    struct Files {
        objects: Vec<u8>,
        index: Vec<u8>,
        map: Vec<u8>,
    }

    /// A repository with one subscription in use and traces of others.
    fn repository() -> Files {
        let filter = object_record(
            "__EventFilter",
            &[
                ("Name", V::Text("Updater")),
                ("CreatorSID", sid()),
                (
                    "Query",
                    V::Text("SELECT * FROM __InstanceCreationEvent WITHIN 60"),
                ),
                ("EventNamespace", V::Text(r"root\cimv2")),
            ],
        );
        let consumer = object_record(
            "CommandLineEventConsumer",
            &[
                ("Name", V::Text("Updater")),
                ("CreatorSID", sid()),
                (
                    "CommandLineTemplate",
                    V::Text("powershell.exe -nop -w hidden -enc AAAA"),
                ),
            ],
        );
        let binding = object_record(
            "__FilterToConsumerBinding",
            &[
                ("Filter", V::Text(r#"__EventFilter.Name="updater""#)),
                (
                    "Consumer",
                    V::Text(r#"\\HOST\ROOT\subscription:CommandLineEventConsumer.Name="Updater""#),
                ),
                ("DeliverSynchronously", V::Flag(false)),
            ],
        );
        // A consumer nothing is bound to. Its command line is longer than
        // a page, and its path is kept as UTF-16 and holds what an event
        // filter's record starts with, which is not a record.
        let long = "x".repeat(PAGE + 500);
        let loose = object_record(
            "CommandLineEventConsumer",
            &[
                ("Name", V::Text("Leftover")),
                ("CommandLineTemplate", V::Long(long)),
                ("ExecutablePath", V::Wide(name_hash("__EventFilter"))),
                ("KillTimeout", V::Number(30)),
            ],
        );
        let timer = object_record(
            "__IntervalTimerInstruction",
            &[
                ("TimerId", V::Text("Every hour")),
                ("IntervalBetweenEvents", V::Number(3_600_000)),
            ],
        );
        let namespace = object_record("__namespace", &[("Name", V::Text("subscription"))]);

        // What was deleted: a consumer, the binding that joined it to the
        // filter still there, and a filter.
        let gone_consumer = object_record(
            "CommandLineEventConsumer",
            &[
                ("Name", V::Text("Gone")),
                ("CommandLineTemplate", V::Text("cmd.exe /c gone.bat")),
            ],
        );
        let gone_binding = object_record(
            "__FilterToConsumerBinding",
            &[
                ("Filter", V::Text(r#"__EventFilter.Name="Updater""#)),
                (
                    "Consumer",
                    V::Text(r#"CommandLineEventConsumer.Name="Gone""#),
                ),
            ],
        );
        let gone_filter = object_record(
            "__EventFilter",
            &[
                ("Name", V::Text("Gone")),
                ("Query", V::Text("SELECT * FROM __TimerEvent")),
            ],
        );

        let mut objects = Objects::default();
        let classes: Vec<(String, Vec<u8>)> = made()
            .iter()
            .map(|class| (class_key(class.0), class_record(class.0)))
            .collect();
        objects.page(&classes, &[]);
        objects.page(
            &[(object_key("ROOT", "__namespace", "subscription"), namespace)],
            &[],
        );
        objects.page(
            &[
                (object_key(SUB, "__EventFilter", "Updater"), filter.clone()),
                (
                    object_key(SUB, "CommandLineEventConsumer", "Updater"),
                    consumer,
                ),
            ],
            // After the records the page lists: the deleted filter.
            &gone_filter,
        );
        objects.page(
            &[(
                object_key(SUB, "CommandLineEventConsumer", "Leftover"),
                loose,
            )],
            &[],
        );
        assert_eq!(objects.pages.len(), 5, "the long record takes two pages");
        objects.gap();
        objects.page(
            &[
                (
                    object_key(SUB, "__FilterToConsumerBinding", "Updater"),
                    binding,
                ),
                (
                    object_key(SUB, "__IntervalTimerInstruction", "Every hour"),
                    timer,
                ),
            ],
            &[],
        );

        // The file: the numbered pages last to first, between two pages
        // the map does not list.
        let old_page = |records: &[&[u8]]| {
            let mut page = vec![0u8; 64];
            for record in records {
                page.extend(*record);
                page.extend([0u8; 24]);
            }
            page.resize(PAGE, 0);
            page
        };
        // A record that says it is longer than what is left of the file.
        let mut cut = gone_filter[..LENGTH_AT].to_vec();
        cut.extend(0x00FF_FFFFu32.to_le_bytes());
        let mut file = old_page(&[&filter, &gone_consumer, &gone_binding]);
        let mut numbered = vec![NONE; objects.pages.len()];
        for (number, page) in objects.pages.iter().enumerate().rev() {
            if !page.is_empty() {
                numbered[number] = (file.len() / PAGE) as u32;
                file.extend(page);
            }
        }
        file.extend(old_page(&[&gone_consumer, &cut]));

        // The index: a page with one key and two pages below it, one of
        // them numbered 0, and a page of the file that is not listed.
        objects.keys.sort();
        let middle = objects.keys.len() / 2;
        let mut index = index_page_bytes(1, &objects.keys[middle..=middle], &[0, 2]);
        let none = |keys: &[String]| vec![NONE; keys.len() + 1];
        let low = &objects.keys[..middle];
        let high = &objects.keys[middle + 1..];
        index.extend(vec![0xEE; PAGE]);
        index.extend(index_page_bytes(2, high, &none(high)));
        index.extend(index_page_bytes(0, low, &none(low)));
        Files {
            objects: file,
            index,
            map: map_file(9, &numbered, &[3, 0, 2], 1),
        }
    }

    fn sources(files: &Files, maps: &[(&str, Vec<u8>)]) -> Vec<SourceFile> {
        let folder = r"C:\Windows\System32\wbem\Repository";
        let mut sources = vec![
            SourceFile::from_bytes(format!(r"{folder}\OBJECTS.DATA"), files.objects.clone()),
            SourceFile::from_bytes(format!(r"{folder}\INDEX.BTR"), files.index.clone()),
        ];
        for (name, data) in maps {
            sources.push(SourceFile::from_bytes(
                format!(r"{folder}\{name}"),
                data.clone(),
            ));
        }
        sources
    }

    #[test]
    fn subscriptions_are_read_from_the_files_and_what_was_deleted_is_found() {
        let files = repository();
        let entries = WmiRepository
            .parse(&sources(&files, &[("MAPPING1.MAP", files.map.clone())]))
            .unwrap();
        crate::assert_declared_fields("wmi_repository", &FIELDS, &entries);
        let which = |record: &str, in_use: bool| -> Vec<&Value> {
            entries
                .iter()
                .filter(|e| e["record"] == record && e["in_use"] == in_use)
                .collect()
        };
        assert!(
            entries.iter().all(|e| e["record"].is_string()),
            "{entries:#?}"
        );
        assert_eq!(entries.len(), 10, "{entries:#?}");

        // What is in use, as the running system would give it.
        let binding = which("binding", true);
        assert_eq!(binding.len(), 1);
        let binding = binding[0];
        assert_eq!(entries[0], *binding, "bindings come first");
        assert_eq!(
            binding["source"],
            r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"
        );
        assert_eq!(binding["found_in"], "index");
        assert_eq!(binding["copies"], Value::Null);
        assert_eq!(binding["matches_current"], Value::Null);
        assert_eq!(binding["written"], 1_705_320_000_000i64);
        assert_eq!(binding["namespace"], SUB);
        assert_eq!(binding["class"], "__FilterToConsumerBinding");
        assert_eq!(binding["filter"], "updater");
        assert_eq!(binding["filter_namespace"], SUB);
        assert_eq!(binding["consumer"], "Updater");
        assert_eq!(binding["consumer_class"], "CommandLineEventConsumer");
        assert_eq!(binding["consumer_namespace"], SUB);
        assert_eq!(
            binding["query"],
            "SELECT * FROM __InstanceCreationEvent WITHIN 60"
        );
        assert_eq!(binding["event_namespace"], r"root\cimv2");
        assert_eq!(
            binding["command_line"],
            "powershell.exe -nop -w hidden -enc AAAA"
        );
        assert_eq!(binding["properties"]["DeliverSynchronously"], false);
        assert_eq!(binding["error"], Value::Null);

        let filters = which("filter", true);
        assert_eq!(filters.len(), 1);
        assert_eq!(filters[0]["name"], "Updater");
        assert_eq!(filters[0]["bound"], true);
        assert_eq!(filters[0]["creator_sid"], "S-1-5-32-544");
        assert_eq!(filters[0]["properties"].get("CreatorSID"), None);
        // A value the object does not give is the class's.
        assert_eq!(filters[0]["query_language"], "WQL");

        let consumers = which("consumer", true);
        assert_eq!(consumers.len(), 2);
        let by = |name: &str| *consumers.iter().find(|e| e["name"] == name).unwrap();
        assert_eq!(by("Updater")["bound"], true);
        assert_eq!(by("Updater")["executable_path"], Value::Null);
        // The class's own default, and one it took over from its parent.
        assert_eq!(by("Updater")["properties"]["KillTimeout"], 7);
        assert_eq!(by("Updater")["properties"]["MachineName"], "here");
        // A record that runs on into the next page, with a text kept as
        // UTF-16. The text looks like the start of a filter and is not
        // taken for one.
        let leftover = by("Leftover");
        assert_eq!(leftover["bound"], false);
        assert_eq!(leftover["command_line"].as_str().unwrap().len(), PAGE + 500);
        assert_eq!(leftover["executable_path"], name_hash("__EventFilter"));
        assert_eq!(leftover["properties"]["KillTimeout"], 30);
        assert_eq!(leftover["creator_sid"], Value::Null);

        let timers = which("timer", true);
        assert_eq!(timers.len(), 1);
        assert_eq!(timers[0]["name"], "Every hour");
        assert_eq!(timers[0]["class"], "__IntervalTimerInstruction");
        assert_eq!(timers[0]["bound"], Value::Null);
        assert_eq!(timers[0]["properties"]["IntervalBetweenEvents"], 3_600_000);

        // What is not: an old copy of the filter, in a page the map does
        // not list.
        let filters = which("filter", false);
        assert_eq!(filters.len(), 3, "{filters:#?}");
        let copy = *filters.iter().find(|e| e["name"] == "Updater").unwrap();
        assert_eq!(copy["found_in"], "unused_page");
        assert_eq!(copy["matches_current"], true);
        assert_eq!(copy["namespace"], SUB);
        assert_eq!(copy["copies"], 1);
        assert_eq!(copy["offset"], 64);
        // A deleted filter, after the records its page lists.
        let gone = *filters.iter().find(|e| e["name"] == "Gone").unwrap();
        assert_eq!(gone["found_in"], "unused_space");
        assert_eq!(gone["matches_current"], false);
        assert_eq!(gone["namespace"], Value::Null);
        assert_eq!(gone["query"], "SELECT * FROM __TimerEvent");
        assert_eq!(gone["bound"], false);
        // A record that cannot be read is still told.
        let cut = *filters.iter().find(|e| e["error"].is_string()).unwrap();
        assert_eq!(cut["class"], "__EventFilter");
        assert_eq!(cut["found_in"], "unused_page");
        assert_eq!(cut["properties"], Value::Null);
        assert_eq!(cut["bound"], Value::Null);
        assert!(cut["error"]
            .as_str()
            .unwrap()
            .starts_with("a record of this class starts here and could not be read"));

        // A deleted consumer, found in two pages and told once.
        let consumers = which("consumer", false);
        assert_eq!(consumers.len(), 1, "{consumers:#?}");
        assert_eq!(consumers[0]["name"], "Gone");
        assert_eq!(consumers[0]["copies"], 2);
        assert_eq!(consumers[0]["matches_current"], false);
        assert_eq!(consumers[0]["command_line"], "cmd.exe /c gone.bat");
        assert_eq!(consumers[0]["bound"], true);
        assert_eq!(consumers[0]["written"], 1_705_320_000_000i64);

        // The deleted binding joins the deleted consumer to the filter
        // that is still there.
        let bindings = which("binding", false);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0]["filter"], "Updater");
        assert_eq!(
            bindings[0]["query"],
            "SELECT * FROM __InstanceCreationEvent WITHIN 60"
        );
        assert_eq!(bindings[0]["consumer"], "Gone");
        assert_eq!(bindings[0]["command_line"], "cmd.exe /c gone.bat");
        assert_eq!(bindings[0]["namespace"], Value::Null);
        assert_eq!(bindings[0]["error"], Value::Null);
    }

    #[test]
    fn the_newest_map_that_can_be_read_is_used_and_what_is_missing_is_said() {
        let files = repository();
        // An older map that lists nothing, and a newer one that is cut
        // short: the one between them is used.
        let older = map_file(3, &[], &[], NONE);
        let mut newer = map_file(12, &[0], &[0], 0);
        newer.truncate(40);
        let entries = WmiRepository
            .parse(&sources(
                &files,
                &[
                    ("MAPPING1.MAP", older.clone()),
                    ("MAPPING2.MAP", files.map.clone()),
                    ("MAPPING3.MAP", newer.clone()),
                ],
            ))
            .unwrap();
        assert_eq!(entries.len(), 10);

        let only = |entries: Vec<Value>| {
            crate::assert_declared_fields("wmi_repository", &FIELDS, &entries);
            assert_eq!(entries.len(), 1, "{entries:#?}");
            assert_eq!(entries[0]["record"], Value::Null);
            entries[0]["error"].as_str().unwrap().to_string()
        };
        // A map that lists nothing: no index.
        let error = only(
            WmiRepository
                .parse(&sources(&files, &[("MAPPING1.MAP", older)]))
                .unwrap(),
        );
        assert_eq!(error, "the index could not be read");
        let error = only(
            WmiRepository
                .parse(&sources(&files, &[("MAPPING3.MAP", newer)]))
                .unwrap(),
        );
        assert!(error.starts_with("a map file could not be read"), "{error}");
        let error = only(WmiRepository.parse(&sources(&files, &[])).unwrap());
        assert_eq!(error, "no map file was collected with it");
        // The layout an older Windows writes.
        let mut old = Vec::new();
        for number in [0xABCDu32, 1, 2, 2, 0, 1, 0, 0xDCBA] {
            old.extend(number.to_le_bytes());
        }
        let error = only(
            WmiRepository
                .parse(&sources(&files, &[("MAPPING1.MAP", old)]))
                .unwrap(),
        );
        assert!(error.contains("Windows Vista and later"), "{error}");

        // Files that are not all there.
        let all = sources(&files, &[("MAPPING1.MAP", files.map.clone())]);
        let error = only(WmiRepository.parse(&all[..1]).unwrap());
        assert_eq!(error, "INDEX.BTR was not collected with it");
        let error = only(WmiRepository.parse(&all[1..]).unwrap());
        assert_eq!(error, "OBJECTS.DATA was not collected with it");
        assert!(WmiRepository.parse(&[]).unwrap().is_empty());

        // An index page that is not one: what the others list is still
        // read, and the loss is said.
        let mut damaged = repository();
        damaged.index[2 * PAGE..2 * PAGE + 4].copy_from_slice(&[0; 4]);
        let entries = WmiRepository
            .parse(&sources(&damaged, &[("MAPPING1.MAP", damaged.map.clone())]))
            .unwrap();
        crate::assert_declared_fields("wmi_repository", &FIELDS, &entries);
        let last = entries.last().unwrap();
        assert_eq!(
            last["error"],
            "1 pages of the index could not be read; objects only they list are missing"
        );
    }

    #[test]
    fn names_are_hashed_as_the_index_writes_them() {
        assert_eq!(
            name_hash("root"),
            "E8C4F9926E52E9240C37C4E59745CEB61A67A77C9F6692EA4295A97E0AF583C5"
        );
        assert_eq!(name_hash("ROOT"), name_hash("Root"));
        let (hash, at) = location("ABC.12.4026531840.299").unwrap();
        assert_eq!((hash, at.page, at.id), ("ABC", 12, 4_026_531_840));
        assert!(location("ABC").is_none());
        assert!(location("ABC.1.2.3.4").is_none());
        assert!(location("ABC.1.x.3").is_none());
    }

    #[test]
    fn what_a_binding_joins_is_read_however_it_is_written() {
        assert_eq!(
            reference(
                r#"\\HOST\ROOT\subscription:NTEventLogEventConsumer.Name="SCM Event Log Consumer""#
            ),
            Some((
                Some(r"ROOT\subscription".into()),
                "NTEventLogEventConsumer".into(),
                "SCM Event Log Consumer".into()
            ))
        );
        assert_eq!(
            reference(r#"__EventFilter.Name="a \"quoted\" one: with a colon""#),
            Some((
                None,
                "__EventFilter".into(),
                r#"a "quoted" one: with a colon"#.into()
            ))
        );
        assert_eq!(reference("nothing to read"), None);
        assert_eq!(sid_text(&json!([1, 9, 0])), None);
        assert_eq!(sid_text(&json!("text")), None);
        assert_eq!(
            sid_text(&json!([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])).as_deref(),
            Some("S-1-5-18")
        );
    }

    /// A real repository, where there is one to read: `FS_WMI` names the
    /// folder its files are in. Every object the index lists is read,
    /// whatever its class, and has to be as long as it says.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_WMI") else {
            return;
        };
        let folder = std::path::Path::new(&folder);
        let file = |name: &str| std::fs::read(folder.join(name)).unwrap();
        let objects = file("OBJECTS.DATA");
        let index = file("INDEX.BTR");
        let (_, objects_map, index_map) = (1..=3)
            .filter_map(|n| maps(&file(&format!("MAPPING{n}.MAP"))).ok())
            .max_by_key(|read| read.0)
            .unwrap();
        let (keys, unread) = index_keys(&index, &index_map);
        let mut repository = Repository::new(&objects, objects_map, &keys);
        let names = repository.namespaces();
        let mut failed = 0;
        for (namespace, class, at) in repository.instances.clone() {
            let read = repository
                .layout(&namespace, &class)
                .and_then(|layout| instance(&layout, &repository.record(at)?.0).map(|_| ()));
            if read.is_err() {
                failed += 1;
            }
        }
        eprintln!(
            "{} keys, {unread} index pages unread, {} classes, {} objects ({failed} unread), {} namespaces",
            keys.len(),
            repository.classes.len(),
            repository.instances.len(),
            names.len()
        );
        assert_eq!((unread, failed), (0, 0));

        let sources: Vec<SourceFile> = ["OBJECTS.DATA", "INDEX.BTR"]
            .into_iter()
            .map(String::from)
            .chain((1..=3).map(|n| format!("MAPPING{n}.MAP")))
            .map(|name| SourceFile::new(format!(r"C:\made\up\{name}"), folder.join(&name)))
            .collect();
        let entries = WmiRepository.parse(&sources).unwrap();
        crate::assert_declared_fields("wmi_repository", &FIELDS, &entries);
        let count = |record: &str, in_use: bool| {
            entries
                .iter()
                .filter(|e| e["record"] == record && e["in_use"] == in_use)
                .count()
        };
        for record in ["binding", "filter", "consumer", "timer"] {
            eprintln!(
                "{record}: {} in use, {} not",
                count(record, true),
                count(record, false)
            );
        }
        eprintln!(
            "{} with an error",
            entries.iter().filter(|e| e["error"].is_string()).count()
        );
        // Where `FS_WMI_OUT` names a file, the entries are written to
        // it, to be compared with what `wmi_persistence` gave.
        if let Ok(out) = std::env::var("FS_WMI_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&entries).unwrap()).unwrap();
        }
    }
}
