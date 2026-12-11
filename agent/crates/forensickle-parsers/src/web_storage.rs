//! What the Chromium browser engine keeps in its web storage, read from
//! the records of its LevelDB stores (see `leveldb`). An app built on
//! the engine keeps its own state the same way.
//!
//! `Local Storage` (one store, under `Local Storage\leveldb`): a record's
//! key is `_`, the site it belongs to, a zero byte and the name the site
//! gave it. The name and the value each begin with a byte that says how
//! the text is written: 0 for UTF-16, low byte first, and 1 for one byte
//! a character. `META:` and `METAACCESS:` records, one a site, say when
//! the site last wrote and how much it holds.
//!
//! `Session Storage` (one store): `namespace-<id>-<site>` names a map by
//! its number, and `map-<number>-<name>` holds one value of that map, as
//! UTF-16, low byte first.
//!
//! `IndexedDB` (one store a site, `<site>.indexeddb.leveldb`): every key
//! begins with which database, which object store and which index it
//! belongs to. A first byte gives the length of each of the three
//! numbers (three bits, three bits, two bits, each one less than the
//! length), and the numbers follow, low byte first. Database 0 describes
//! the databases: a key there of 201, the site and a database's name
//! (each a count of UTF-16 units and the units, high byte first) holds
//! the database's number, low byte first. Object store 0 of a database describes the database;
//! index 1 of an object store is its records, whose keys continue with
//! the record's own key. A record's value is a version number, as a
//! varint, then the value as the engine writes a script's value out.
//!
//! A script's value as written out: `FF` and a version from the page
//! engine, then `FF` and a version from the script engine, then the
//! value, each part led by a one-byte tag. The tags read here are the
//! ones for plain data: objects, arrays, strings, numbers, dates, maps
//! and sets. A value that holds something else (a file, an image, an
//! error) is not read, and what reads the store gives it as stored. A
//! long value may be packed (Snappy) or kept in a file of its own beside
//! the store. The first is unpacked. Of the second the record holds only
//! a note: the file's size and which of the record's files it is. Index 3
//! of the object store holds, under the record's key, the list of the
//! record's files, each with a number, and the file with that number is
//! `<site>.indexeddb.blob\<database>\<two digits>\<number>`, the
//! database and the number in hexadecimal and the two digits the
//! number's second byte. The file holds the value as a record would.
//!
//! The layouts are from the engine's source (`components/services/
//! storage/dom_storage`, `content/browser/indexed_db/
//! indexed_db_leveldb_coding.cc`, `v8/src/objects/value-serializer.cc`).

use serde_json::{json, Map, Number, Value};

use crate::leveldb::{unsnap, varint, Corrupt};

/// UTF-16 text, the low byte of each unit first unless `big`.
pub fn utf16(bytes: &[u8], big: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if big {
                u16::from_be_bytes([pair[0], pair[1]])
            } else {
                u16::from_le_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

/// Text with one byte a character.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

/// What a record of `Local Storage` is.
#[derive(Debug, PartialEq)]
pub enum LocalKey {
    /// A value a site stored, under the name it gave it.
    Item {
        site: String,
        name: String,
    },
    /// What the store keeps about a site.
    About {
        site: String,
    },
    Other,
}

pub fn local_key(key: &[u8]) -> LocalKey {
    for prefix in [&b"META:"[..], b"METAACCESS:"] {
        if let Some(site) = key.strip_prefix(prefix) {
            return LocalKey::About {
                site: String::from_utf8_lossy(site).into_owned(),
            };
        }
    }
    let Some(rest) = key.strip_prefix(b"_") else {
        return LocalKey::Other;
    };
    let Some(end) = rest.iter().position(|byte| *byte == 0) else {
        return LocalKey::Other;
    };
    match local_text(&rest[end + 1..]) {
        Some(name) => LocalKey::Item {
            site: String::from_utf8_lossy(&rest[..end]).into_owned(),
            name,
        },
        None => LocalKey::Other,
    }
}

/// A name or a value of `Local Storage` as text: its first byte says how
/// it is written.
pub fn local_text(bytes: &[u8]) -> Option<String> {
    match bytes.split_first()? {
        (0, text) => Some(utf16(text, false)),
        (1, text) => Some(latin1(text)),
        _ => None,
    }
}

/// What a record of `Session Storage` is.
#[derive(Debug, PartialEq)]
pub enum SessionKey {
    /// One value of the map with this number.
    Item {
        map: String,
        name: String,
    },
    /// Which map a site has in one session: the record's value is the
    /// map's number, as text.
    Namespace {
        session: String,
        site: String,
    },
    Other,
}

pub fn session_key(key: &[u8]) -> SessionKey {
    if let Some(rest) = key.strip_prefix(b"map-") {
        if let Some(end) = rest.iter().position(|byte| *byte == b'-') {
            let name = &rest[end + 1..];
            // Names are UTF-16 in what was seen; one written a byte a
            // character is taken as it is.
            let wide = name.len() % 2 == 0
                && !name.is_empty()
                && name.chunks_exact(2).filter(|pair| pair[1] == 0).count() * 2 >= name.len() / 2;
            return SessionKey::Item {
                map: String::from_utf8_lossy(&rest[..end]).into_owned(),
                name: if wide {
                    utf16(name, false)
                } else {
                    String::from_utf8_lossy(name).into_owned()
                },
            };
        }
    }
    if let Some(rest) = key.strip_prefix(b"namespace-") {
        let text = String::from_utf8_lossy(rest);
        // The session's id is 36 characters, then a dash and the site.
        if let (Some(session), Some(site)) = (text.get(..36), text.get(37..)) {
            return SessionKey::Namespace {
                session: session.to_string(),
                site: site.to_string(),
            };
        }
    }
    SessionKey::Other
}

/// Where in an `IndexedDB` store a record belongs, and the rest of its key.
#[derive(Debug, PartialEq)]
pub struct Place<'a> {
    pub database: u64,
    pub store: u64,
    pub index: u64,
    pub rest: &'a [u8],
}

pub fn place(key: &[u8]) -> Option<Place<'_>> {
    let (first, rest) = key.split_first()?;
    let lengths = [
        usize::from(first >> 5) + 1,
        usize::from(first >> 2 & 7) + 1,
        usize::from(first & 3) + 1,
    ];
    let mut at = 0;
    let mut numbers = [0u64; 3];
    for (number, length) in numbers.iter_mut().zip(lengths) {
        let bytes = rest.get(at..at + length)?;
        *number = bytes
            .iter()
            .rev()
            .fold(0, |value, byte| value << 8 | u64::from(*byte));
        at += length;
    }
    Some(Place {
        database: numbers[0],
        store: numbers[1],
        index: numbers[2],
        rest: &rest[at..],
    })
}

/// What a record of `IndexedDB` is, from where it belongs.
#[derive(Debug, PartialEq)]
pub enum Held<'a> {
    /// The name of the database (its value is UTF-16, high byte first).
    DatabaseName,
    /// A database of this name: the value is its number (see [`little`]).
    DatabaseNamed { name: String },
    /// The name of object store `store` (the same).
    StoreName { store: u64 },
    /// A record of an object store: the rest of the key is its own key.
    Record { key: &'a [u8] },
    /// The files a record's value has of its own beside the store (see
    /// [`file_numbers`]): the rest of the key is the record's key.
    Files { key: &'a [u8] },
    /// An entry of one of the object store's indexes.
    Index,
    /// The store's own bookkeeping.
    Other,
}

pub fn held<'a>(place: &Place<'a>) -> Held<'a> {
    match (place.database, place.store, place.index) {
        (0, 0, 0) => match place.rest {
            [201, rest @ ..] => {
                let mut at = 0;
                // The site, then the name.
                match (counted(rest, &mut at), counted(rest, &mut at)) {
                    (Some(_), Some(name)) if at == rest.len() => Held::DatabaseNamed { name },
                    _ => Held::Other,
                }
            }
            _ => Held::Other,
        },
        (0, ..) => Held::Other,
        (_, 0, 0) => match place.rest {
            [1] => Held::DatabaseName,
            [50, rest @ ..] => {
                let mut at = 0;
                match (varint(rest, &mut at), rest.get(at..)) {
                    (Some(store), Some([0])) => Held::StoreName { store },
                    _ => Held::Other,
                }
            }
            _ => Held::Other,
        },
        (_, 0, _) => Held::Other,
        (_, _, 1) => Held::Record { key: place.rest },
        (_, _, 3) => Held::Files { key: place.rest },
        (_, _, index) if index >= 30 => Held::Index,
        _ => Held::Other,
    }
}

/// Text written as a count of UTF-16 units and the units, high byte
/// first.
fn counted(data: &[u8], at: &mut usize) -> Option<String> {
    let units = usize::try_from(varint(data, at)?).ok()?;
    let bytes = data.get(*at..at.checked_add(units.checked_mul(2)?)?)?;
    *at += bytes.len();
    Some(utf16(bytes, true))
}

/// A number written low byte first, in as many bytes as it needs.
pub fn little(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .rev()
        .fold(0, |value, byte| value << 8 | u64::from(*byte))
}

fn double(data: &[u8], at: &mut usize) -> Option<f64> {
    let bytes = data.get(*at..*at + 8)?;
    *at += 8;
    Some(f64::from_le_bytes(bytes.try_into().ok()?))
}

/// A number as JSON holds it: whole where it is whole, nothing where it
/// is not a number at all.
fn number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 9_007_199_254_740_992.0 {
        json!(value as i64)
    } else {
        Number::from_f64(value).map_or(Value::Null, Value::Number)
    }
}

/// The key of a record of an object store: text, a number, a date (as a
/// number of milliseconds), bytes (as hexadecimal) or a list of keys.
pub fn record_key(data: &[u8], at: &mut usize) -> Option<Value> {
    let kind = *data.get(*at)?;
    *at += 1;
    match kind {
        0 | 5 => Some(Value::Null),
        1 => counted(data, at).map(Value::String),
        2 | 3 => double(data, at).map(number),
        4 => {
            let count = varint(data, at)?;
            let mut keys = Vec::new();
            for _ in 0..count {
                keys.push(record_key(data, at)?);
            }
            Some(Value::Array(keys))
        }
        6 => {
            let length = usize::try_from(varint(data, at)?).ok()?;
            let bytes = data.get(*at..at.checked_add(length)?)?;
            *at += length;
            Some(json!(bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()))
        }
        _ => None,
    }
}

/// The value of a record of an object store.
#[derive(Debug, PartialEq)]
pub enum RecordValue {
    Read(Value),
    /// It is in a file of its own beside the store: `size` bytes, in
    /// the file at this place in the record's list of files.
    InFile {
        size: u64,
        place: u64,
    },
    Unread(Corrupt),
}

impl From<Result<Value, Corrupt>> for RecordValue {
    fn from(read: Result<Value, Corrupt>) -> Self {
        match read {
            Ok(read) => RecordValue::Read(read),
            Err(e) => RecordValue::Unread(e),
        }
    }
}

pub fn record_value(value: &[u8]) -> RecordValue {
    let mut at = 0;
    if varint(value, &mut at).is_none() {
        return RecordValue::Unread(Corrupt("the value has no version"));
    }
    let written = &value[at..];
    // A long value is wrapped: the page engine's lead, then 1 for a file
    // of its own or 2 for packed bytes.
    if let [0xff, 0x11, 1, note @ ..] = written {
        let mut at = 0;
        return match (varint(note, &mut at), varint(note, &mut at)) {
            (Some(size), Some(place)) => RecordValue::InFile { size, place },
            _ => RecordValue::Unread(Corrupt(
                "the note of the value's own file ends before it is whole",
            )),
        };
    }
    file_value(written).into()
}

/// A value as a file of its own holds it, and as a record does after its
/// version: written out as it is, or packed.
pub fn file_value(written: &[u8]) -> Result<Value, Corrupt> {
    match written {
        [0xff, 0x11, 2, packed @ ..] => script_value(&unsnap(packed)?),
        _ => script_value(written),
    }
}

/// The numbers of the files a record's value has of its own, in the
/// order of the record's list (the value of a [`Held::Files`] record).
/// Each file is written as its kind (0 for bytes, 1 for a named file),
/// its number, its content type, and then its size or its name. A list
/// that goes on to something else is read as far as that.
pub fn file_numbers(value: &[u8]) -> Vec<u64> {
    let mut numbers = Vec::new();
    let mut at = 0;
    while let Some(kind @ (0 | 1)) = value.get(at).copied() {
        at += 1;
        let Some(number) = varint(value, &mut at) else {
            break;
        };
        // The content type, and the name of a named file: a count of
        // UTF-16 units, then the units.
        let text = |at: &mut usize| -> Option<()> {
            let units = usize::try_from(varint(value, at)?).ok()?;
            let end = at.checked_add(units.checked_mul(2)?)?;
            value.get(*at..end)?;
            *at = end;
            Some(())
        };
        if text(&mut at).is_none() {
            break;
        }
        let rest = if kind == 1 {
            text(&mut at)
        } else {
            varint(value, &mut at).map(|_| ())
        };
        if rest.is_none() {
            break;
        }
        numbers.push(number);
    }
    numbers
}

/// A script's value as the engine writes it out, as JSON.
pub fn script_value(data: &[u8]) -> Result<Value, Corrupt> {
    const LEAD: Corrupt = Corrupt("the value does not begin as a written value does");
    let mut at = 0;
    // The page engine's lead, where there is one.
    if data.first() == Some(&0xff) {
        at = 1;
        let version = varint(data, &mut at).ok_or(LEAD)?;
        if data.get(at) == Some(&0xfe) {
            // Where a list of what the value needs is kept: 8 and 4 bytes.
            at += 13;
        }
        if data.get(at) != Some(&0xff) {
            // No second lead: the first was the script engine's own.
            let _ = version;
        } else {
            at += 1;
            varint(data, &mut at).ok_or(LEAD)?;
        }
    }
    let mut reader = Reader {
        data,
        at,
        seen: Vec::new(),
    };
    reader.value(0)
}

/// A list that was written as its places and what each holds, as a list:
/// a place that holds nothing is null. Where a name is not a place in
/// the list, or the list says it is far longer than what it holds, it is
/// given as the names and values it was written as.
fn listed(held: Map<String, Value>, length: u64) -> Value {
    let places: Option<Vec<usize>> = held
        .keys()
        .map(|name| {
            name.parse::<usize>()
                .ok()
                .filter(|at| (*at as u64) < length)
        })
        .collect();
    match places {
        Some(places) if length <= held.len() as u64 * 4 + 16 => {
            let mut items = vec![Value::Null; length as usize];
            for (at, value) in places.into_iter().zip(held.into_iter().map(|(_, v)| v)) {
                items[at] = value;
            }
            Value::Array(items)
        }
        _ => Value::Object(held),
    }
}

const SHORT: Corrupt = Corrupt("the value ends before it is whole");
const DEEP: Corrupt = Corrupt("the value is nested deeper than is read");
const UNREAD: Corrupt = Corrupt("the value holds a kind of thing that is not read");

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    /// Every object so far, in the order begun: a later part of the
    /// value may point back at one by its number.
    seen: Vec<Value>,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Corrupt> {
        let byte = *self.data.get(self.at).ok_or(SHORT)?;
        self.at += 1;
        Ok(byte)
    }

    fn peek(&mut self) -> Result<u8, Corrupt> {
        // Zero bytes are put before some strings to line them up.
        while self.data.get(self.at) == Some(&0) {
            self.at += 1;
        }
        self.data.get(self.at).copied().ok_or(SHORT)
    }

    fn varint(&mut self) -> Result<u64, Corrupt> {
        varint(self.data, &mut self.at).ok_or(SHORT)
    }

    fn bytes(&mut self, length: u64) -> Result<&[u8], Corrupt> {
        let length = usize::try_from(length).map_err(|_| SHORT)?;
        let end = self.at.checked_add(length).ok_or(SHORT)?;
        let bytes = self.data.get(self.at..end).ok_or(SHORT)?;
        self.at = end;
        Ok(bytes)
    }

    fn double(&mut self) -> Result<f64, Corrupt> {
        double(self.data, &mut self.at).ok_or(SHORT)
    }

    /// Begins an object, which takes the next number.
    fn begin(&mut self) -> usize {
        self.seen.push(Value::Null);
        self.seen.len() - 1
    }

    fn end(&mut self, number: usize, value: Value) -> Value {
        self.seen[number] = value.clone();
        value
    }

    /// Names and values until `close`, then how many there were.
    fn properties(&mut self, close: u8, depth: usize) -> Result<Map<String, Value>, Corrupt> {
        let mut held = Map::new();
        while self.peek()? != close {
            let name = match self.value(depth)? {
                Value::String(name) => name,
                other => other.to_string(),
            };
            held.insert(name, self.value(depth)?);
        }
        self.at += 1;
        self.varint()?;
        Ok(held)
    }

    fn value(&mut self, depth: usize) -> Result<Value, Corrupt> {
        if depth > 200 {
            return Err(DEEP);
        }
        let below = depth + 1;
        self.peek()?;
        Ok(match self.byte()? {
            b'_' | b'0' | b'-' => Value::Null,
            b'T' | b'y' => json!(true),
            b'F' | b'x' => json!(false),
            b'I' => {
                let folded = self.varint()?;
                json!((folded >> 1) as i64 ^ -((folded & 1) as i64))
            }
            b'U' => json!(self.varint()?),
            b'N' | b'n' => number(self.double()?),
            b'D' => {
                let number_of = self.begin();
                let when = number(self.double()?);
                self.end(number_of, when)
            }
            b'Z' | b'z' => {
                let lead = self.varint()?;
                let digits = self.bytes(lead >> 1)?;
                let text: String = digits.iter().rev().map(|b| format!("{b:02x}")).collect();
                json!(format!("{}0x{text}", if lead & 1 == 1 { "-" } else { "" }))
            }
            b'S' => {
                let length = self.varint()?;
                json!(String::from_utf8_lossy(self.bytes(length)?))
            }
            b'"' => {
                let length = self.varint()?;
                json!(latin1(self.bytes(length)?))
            }
            b'c' => {
                let length = self.varint()?;
                json!(utf16(self.bytes(length)?, false))
            }
            b's' => {
                let number_of = self.begin();
                let text = self.value(below)?;
                self.end(number_of, text)
            }
            b'R' => {
                let number_of = self.begin();
                let pattern = self.value(below)?;
                self.varint()?;
                self.end(number_of, pattern)
            }
            b'^' => {
                let number_of = usize::try_from(self.varint()?).map_err(|_| SHORT)?;
                self.seen.get(number_of).cloned().unwrap_or(Value::Null)
            }
            b'o' => {
                let number_of = self.begin();
                let held = self.properties(b'{', below)?;
                self.end(number_of, Value::Object(held))
            }
            b'A' => {
                let number_of = self.begin();
                let length = self.varint()?;
                let mut items = Vec::new();
                for _ in 0..length {
                    items.push(self.value(below)?);
                }
                // Names given to the list beside its items: none in
                // plain data, and left out if there are.
                self.properties(b'$', below)?;
                self.varint()?;
                self.end(number_of, Value::Array(items))
            }
            b'a' => {
                // A list written as the places that hold something.
                let number_of = self.begin();
                let length = self.varint()?;
                let held = self.properties(b'@', below)?;
                self.varint()?;
                let value = listed(held, length);
                self.end(number_of, value)
            }
            b';' | b'\'' => {
                let close = if self.data[self.at - 1] == b';' {
                    b':'
                } else {
                    b','
                };
                let number_of = self.begin();
                let mut items = Vec::new();
                while self.peek()? != close {
                    items.push(self.value(below)?);
                }
                self.at += 1;
                self.varint()?;
                // A map as its pairs, a set as its members.
                let value = if close == b':' {
                    Value::Array(
                        items
                            .chunks(2)
                            .map(|pair| Value::Array(pair.to_vec()))
                            .collect(),
                    )
                } else {
                    Value::Array(items)
                };
                self.end(number_of, value)
            }
            _ => return Err(UNREAD),
        })
    }
}

/// Made-up records of an `IndexedDB` store, for the tests here and of
/// what reads one.
#[cfg(test)]
pub mod made_up {
    use serde_json::Value;

    use crate::leveldb::made_up::varint;

    pub fn wide(text: &str, big: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    }

    /// The key of what is at this database, object store and index, each
    /// below 256, with the rest of the key.
    pub fn key(database: u8, store: u8, index: u8, rest: &[u8]) -> Vec<u8> {
        let mut out = vec![0, database, store, index];
        out.extend(rest);
        out
    }

    /// A record's own key that is text.
    pub fn text_key(text: &str) -> Vec<u8> {
        let mut out = vec![1];
        out.extend(varint(text.encode_utf16().count() as u64));
        out.extend(wide(text, true));
        out
    }

    /// The name of a database or an object store, as its record holds it.
    pub fn name(text: &str) -> Vec<u8> {
        wide(text, true)
    }

    fn part(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Null => out.push(b'0'),
            Value::Bool(true) => out.push(b'T'),
            Value::Bool(false) => out.push(b'F'),
            Value::Number(number) => match number.as_i64() {
                Some(whole) if i32::try_from(whole).is_ok() => {
                    out.push(b'I');
                    out.extend(varint(((whole << 1) ^ (whole >> 63)) as u64));
                }
                _ => {
                    out.push(b'N');
                    out.extend(number.as_f64().unwrap_or_default().to_le_bytes());
                }
            },
            Value::String(text) if text.is_ascii() => {
                out.push(b'"');
                out.extend(varint(text.len() as u64));
                out.extend(text.bytes());
            }
            Value::String(text) => {
                let units = wide(text, false);
                out.push(b'c');
                out.extend(varint(units.len() as u64));
                out.extend(units);
            }
            Value::Array(items) => {
                out.push(b'A');
                out.extend(varint(items.len() as u64));
                for item in items {
                    part(item, out);
                }
                out.extend([b'$', 0]);
                out.extend(varint(items.len() as u64));
            }
            Value::Object(held) => {
                out.push(b'o');
                for (name, value) in held {
                    part(&Value::String(name.clone()), out);
                    part(value, out);
                }
                out.push(b'{');
                out.extend(varint(held.len() as u64));
            }
        }
    }

    /// JSON written out as the engine writes a script's value, with both
    /// leads: what a file of a value's own holds.
    pub fn written(value: &Value) -> Vec<u8> {
        let mut out = vec![0xff, 0x14, 0xff, 0x0f];
        part(value, &mut out);
        out
    }

    /// The same as the value of a record: a version first.
    pub fn record(value: &Value) -> Vec<u8> {
        let mut out = vec![3];
        out.extend(written(value));
        out
    }

    /// The note a record holds of a value in a file of its own, the
    /// first of the record's files.
    pub fn in_file(size: u64) -> Vec<u8> {
        let mut out = vec![3, 0xff, 0x11, 1];
        out.extend(varint(size));
        out.push(0);
        out
    }

    /// A record's list of one file of bytes, with this number.
    pub fn files(number: u64, size: u64) -> Vec<u8> {
        let mut out = vec![0];
        out.extend(varint(number));
        out.push(0);
        out.extend(varint(size));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leveldb::made_up::{snapped, varint as written};

    #[test]
    fn a_list_written_as_its_places_is_a_list() {
        // Three long, with the first and the last place holding something.
        assert_eq!(
            script_value(b"\xff\x0fa\x03I\x00\"\x01aI\x04\"\x01b@\x02\x03").unwrap(),
            json!(["a", null, "b"])
        );
        // A name that is no place in the list: as it was written.
        assert_eq!(
            script_value(b"\xff\x0fa\x01I\x00T\"\x04nameF@\x02\x01").unwrap(),
            json!({"0": true, "name": false})
        );
        // One that says it is far longer than what it holds.
        assert_eq!(
            script_value(b"\xff\x0fa\xe8\x07I\x00T@\x01\xe8\x07").unwrap(),
            json!({"0": true})
        );
    }

    #[test]
    fn what_is_made_up_reads_back_and_a_list_of_files_gives_its_numbers() {
        let value = json!({
            "text": "d\u{e9}j\u{e0}", "n": -3, "when": 1_709_288_430_250i64,
            "half": 0.5, "list": [1, {"a": null}, "b"], "yes": true,
        });
        assert_eq!(script_value(&made_up::written(&value)).unwrap(), value);
        assert_eq!(
            record_value(&made_up::record(&value)),
            RecordValue::Read(value)
        );
        assert_eq!(
            record_value(&made_up::in_file(500)),
            RecordValue::InFile {
                size: 500,
                place: 0
            }
        );
        let key = made_up::key(8, 2, 3, &made_up::text_key("k"));
        let at = place(&key).unwrap();
        assert!(matches!(held(&at), Held::Files { .. }));
        // Bytes numbered 300, then a named file numbered 7.
        let mut list = made_up::files(300, 500);
        list.extend([1, 7, 2]);
        list.extend(made_up::wide("ab", true));
        list.push(1);
        list.extend(made_up::wide("n", true));
        assert_eq!(file_numbers(&list), [300, 7]);
        // Cut short, it gives what came whole.
        assert_eq!(file_numbers(&list[..list.len() - 1]), [300]);
    }

    fn wide(text: &str, big: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn local_and_session_records_are_told_apart() {
        let mut key = b"_https://example.com\0\x01".to_vec();
        key.extend(b"theme");
        assert_eq!(
            local_key(&key),
            LocalKey::Item {
                site: "https://example.com".into(),
                name: "theme".into()
            }
        );
        assert_eq!(
            local_key(b"META:https://example.com"),
            LocalKey::About {
                site: "https://example.com".into()
            }
        );
        assert_eq!(local_key(b"VERSION"), LocalKey::Other);
        let mut value = vec![0];
        value.extend(wide("d\u{e9}j\u{e0}", false));
        assert_eq!(local_text(&value).as_deref(), Some("d\u{e9}j\u{e0}"));
        assert_eq!(local_text(b"\x01dark").as_deref(), Some("dark"));

        let mut key = b"map-12-".to_vec();
        key.extend(wide("draft", false));
        assert_eq!(
            session_key(&key),
            SessionKey::Item {
                map: "12".into(),
                name: "draft".into()
            }
        );
        assert_eq!(
            session_key(b"namespace-01234567_89ab_cdef_0123_456789abcdef-https://example.com/"),
            SessionKey::Namespace {
                session: "01234567_89ab_cdef_0123_456789abcdef".into(),
                site: "https://example.com/".into()
            }
        );
    }

    #[test]
    fn an_indexeddb_key_says_where_it_belongs() {
        // Database 1, object store 0, index 0: the database's name.
        let at = place(&[0, 1, 0, 0, 1]).unwrap();
        assert_eq!((at.database, at.store, at.index), (1, 0, 0));
        assert_eq!(held(&at), Held::DatabaseName);
        // The name of object store 2.
        assert_eq!(
            held(&place(&[0, 1, 0, 0, 50, 2, 0]).unwrap()),
            Held::StoreName { store: 2 }
        );
        // In database 0, a database's name, which holds its number.
        let mut key = vec![0, 0, 0, 0, 201, 2];
        key.extend(wide("ab", true));
        key.push(5);
        key.extend(wide("cache", true));
        assert_eq!(
            held(&place(&key).unwrap()),
            Held::DatabaseNamed {
                name: "cache".into()
            }
        );
        assert_eq!(little(&[0x2c, 0x01]), 300);
        // A database number of two bytes, and a record keyed by text.
        let mut key = vec![0b0010_0000, 0x2c, 0x01, 2, 1, 1, 2];
        key.extend(wide("id", true));
        let at = place(&key).unwrap();
        assert_eq!((at.database, at.store, at.index), (300, 2, 1));
        let Held::Record { key } = held(&at) else {
            panic!("not a record");
        };
        assert_eq!(record_key(key, &mut 0), Some(json!("id")));
        // A list of a number and a date.
        let mut key = vec![4, 2, 3];
        key.extend(7.0f64.to_le_bytes());
        key.push(2);
        key.extend(1_709_288_430_250.0f64.to_le_bytes());
        assert_eq!(
            record_key(&key, &mut 0),
            Some(json!([7, 1_709_288_430_250i64]))
        );
    }

    /// `{"name":"Ada","n":-3,"list":[true,null,"é"],"when":<date>,"same":<the list>}`
    fn written_value() -> Vec<u8> {
        let mut out = vec![0xff, 0x0f, b'o'];
        out.extend(b"\"\x04name\"\x03Ada");
        out.extend(b"\"\x01nI\x05");
        out.extend(b"\"\x04listA\x03T0c\x02\xe9\x00$\x00\x03");
        out.extend(b"\"\x04whenD");
        out.extend(1_709_288_430_250.0f64.to_le_bytes());
        out.extend(b"\"\x04same^\x01");
        out.extend(b"{\x05");
        out
    }

    #[test]
    fn a_written_value_is_read_as_json() {
        let expected = json!({
            "name": "Ada",
            "n": -3,
            "list": [true, null, "\u{e9}"],
            "when": 1_709_288_430_250i64,
            "same": [true, null, "\u{e9}"],
        });
        assert_eq!(script_value(&written_value()).unwrap(), expected);

        // As a record holds it: a version, then the page engine's lead.
        let mut record = written(3);
        record.extend([0xff, 0x14]);
        record.extend(written_value());
        assert_eq!(record_value(&record), RecordValue::Read(expected.clone()));

        // Packed, and in a file of its own.
        let mut whole = vec![0xff, 0x14];
        whole.extend(written_value());
        let mut record = written(3);
        record.extend([0xff, 0x11, 2]);
        record.extend(snapped(&whole));
        assert_eq!(record_value(&record), RecordValue::Read(expected.clone()));
        assert_eq!(
            record_value(&[3, 0xff, 0x11, 1, 0x90, 0x4e, 2]),
            RecordValue::InFile {
                size: 10_000,
                place: 2
            }
        );
        // In a file, a value is as a record holds it after its version.
        assert_eq!(file_value(&record[1..]).unwrap(), expected);

        // A map and a set.
        assert_eq!(
            script_value(b"\xff\x0f;\"\x01aI\x02:\x02").unwrap(),
            json!([["a", 1]])
        );
        assert_eq!(
            script_value(b"\xff\x0f'I\x02I\x04,\x02").unwrap(),
            json!([1, 2])
        );
        // Something that is not plain data, and a value cut short.
        assert_eq!(script_value(b"\xff\x0f\\b"), Err(UNREAD));
        assert_eq!(script_value(b"\xff\x0fo\"\x04na"), Err(SHORT));
    }
}
