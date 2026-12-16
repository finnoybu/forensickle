//! The keychains: what is kept in them, and never the secrets.
//!
//! A Mac keeps passwords, keys and certificates in keychains of two
//! kinds. The older is a file of its own format (`login.keychain-db`
//! for each person, `System.keychain` for the Mac), in which each
//! item's name, account, service or server and dates are written in
//! the clear and only the secret is encrypted. The newer is a database
//! (`keychain-2.db`), in which nearly everything about an item is
//! encrypted and what can be read is which program's group it belongs
//! to, when it was made and changed, how it is protected and whether
//! it is synchronised.
//!
//! Either way the secret is not read: an entry gives only how many
//! bytes the item's data comes to. That is enough to say which
//! programs and services a person kept credentials for, and when.
//!
//! The older file says itself which tables it has and what each
//! table's attributes are called, and is read by that.
//!
//! `keychain`: one entry for each item.
//!   source              the keychain
//!   keychain            `file` for the older kind, `database` for the
//!                       newer
//!   record_type         `generic_password`, `internet_password`,
//!                       `appleshare_password`, `certificate`,
//!                       `public_key`, `private_key`, `symmetric_key`
//!   record_number       the item's number in its table
//!   name, account, service, server, security_domain, protocol,
//!   auth_type, port, path, description, comment, creator, item_type
//!                       as the older kind has them
//!   created, modified   UTC epoch ms
//!   access_group        the newer kind: the group of programs the
//!                       item belongs to
//!   protection          the newer kind: when the item can be read
//!   synchronised, removed, view, uuid
//!                       the newer kind: whether it is synchronised
//!                       between devices, whether it is the mark left
//!                       by a removed item, the view it is
//!                       synchronised in, and its identifier
//!   data_size           how many bytes the item's data comes to
//!   values              the item's other attributes: for a key, what
//!                       it is for and how long it is
//!   error               a keychain that could not be read

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::plist::mac_time;
use crate::sqlite::{is_side_file, open_beside, Database, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "keychain",
    "record_type",
    "record_number",
    "name",
    "account",
    "service",
    "server",
    "security_domain",
    "protocol",
    "auth_type",
    "port",
    "path",
    "description",
    "comment",
    "creator",
    "item_type",
    "created",
    "modified",
    "access_group",
    "protection",
    "synchronised",
    "removed",
    "view",
    "uuid",
    "data_size",
    "values",
    "error",
];

/// The attributes of the older kind given fields of their own.
const NAMED: [(&str, &str); 15] = [
    ("cdat", "created"),
    ("mdat", "modified"),
    ("desc", "description"),
    ("icmt", "comment"),
    ("crtr", "creator"),
    ("type", "item_type"),
    ("PrintName", "name"),
    ("acct", "account"),
    ("svce", "service"),
    ("srvr", "server"),
    ("sdmn", "security_domain"),
    ("ptcl", "protocol"),
    ("atyp", "auth_type"),
    ("port", "port"),
    ("path", "path"),
];

/// The most bytes of a value that is not text that are given.
const MOST_BYTES: usize = 64;
/// The most records a table is read for.
const MOST_RECORDS: usize = 1_000_000;

pub(crate) fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Four letters a number stands for, where it does.
fn four(number: u32) -> Option<String> {
    let bytes = number.to_be_bytes();
    bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        .then(|| String::from_utf8_lossy(&bytes).trim_end().to_string())
}

/// Bytes as text where they are text, and as hex where they are not.
pub(crate) fn text_or_hex(bytes: &[u8]) -> Value {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    match std::str::from_utf8(trimmed) {
        Ok(text) if !text.is_empty() && !text.chars().any(char::is_control) => json!(text),
        _ if bytes.is_empty() => Value::Null,
        _ => {
            let mut hex: String = bytes
                .iter()
                .take(MOST_BYTES)
                .map(|byte| format!("{byte:02X}"))
                .collect();
            if bytes.len() > MOST_BYTES {
                hex.push_str(&format!("... ({} bytes)", bytes.len()));
            }
            json!(hex)
        }
    }
}

/// A date written as `YYYYMMDDhhmmssZ`, as UTC epoch milliseconds.
fn date(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text.get(..14)?).ok()?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| text[from..to].parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days since the start of 1970, by the civil calendar.
    let years = if month <= 2 { year - 1 } else { year };
    let era = years.div_euclid(400);
    let of_era = years.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((days * 86_400 + part(8, 10)? * 3600 + part(10, 12)? * 60 + part(12, 14)?) * 1000)
}

/// One attribute of a table: what it is called and how it is written.
pub(crate) struct Attribute {
    pub(crate) name: String,
    format: u32,
}

/// The records of a table, by where each begins.
pub(crate) fn records(file: &[u8], table: usize) -> Vec<usize> {
    let slots = u32_at(file, table + 24).unwrap_or(0) as usize;
    (0..slots.min(MOST_RECORDS))
        .filter_map(|slot| u32_at(file, table + 28 + 4 * slot))
        // A slot that is free is odd, or nothing.
        .filter(|place| *place != 0 && place % 4 == 0)
        .map(|place| table + place as usize)
        .collect()
}

/// An attribute's value in a record, by the place the record gives.
fn value<'a>(file: &'a [u8], record: usize, number: usize) -> Option<&'a [u8]> {
    let place = u32_at(file, record + 24 + 4 * number)? & !1;
    if place == 0 {
        return None;
    }
    file.get(record + place as usize..)
}

fn number_of(file: &[u8], record: usize, number: usize) -> Option<u32> {
    u32_at(value(file, record, number)?, 0)
}

pub(crate) fn bytes_in<'a>(file: &'a [u8], record: usize, number: usize) -> Option<&'a [u8]> {
    let at = value(file, record, number)?;
    at.get(4..4 + u32_at(at, 0)? as usize)
}

pub(crate) fn type_of(table: u32) -> String {
    match table {
        0x0f => "public_key".into(),
        0x10 => "private_key".into(),
        0x11 => "symmetric_key".into(),
        0x8000_0000 => "generic_password".into(),
        0x8000_0001 => "appleshare_password".into(),
        0x8000_0002 => "internet_password".into(),
        0x8000_1000 => "certificate".into(),
        other => format!("{other:#010x}"),
    }
}

/// The tables of a keychain of the older kind, each with where it
/// begins, and what each table's attributes are.
#[allow(clippy::type_complexity)]
pub(crate) fn tables_of(
    bytes: &[u8],
) -> Result<(Vec<(u32, usize)>, HashMap<u32, Vec<Attribute>>), String> {
    let schema = u32_at(bytes, 12).ok_or("the keychain is cut short")? as usize;
    let count = u32_at(bytes, schema + 4).ok_or("the keychain is cut short")? as usize;
    let mut tables: Vec<(u32, usize)> = Vec::new();
    for index in 0..count.min(4096) {
        let place = schema
            + u32_at(bytes, schema + 8 + 4 * index).ok_or("the list of tables is cut short")?
                as usize;
        tables.push((
            u32_at(bytes, place + 4).ok_or("a table is cut short")?,
            place,
        ));
    }
    // The table that says what each table's attributes are: for each,
    // the table, the attribute's number, how its name is given, its
    // name, and how its value is written.
    let described = tables
        .iter()
        .find(|(id, _)| *id == 2)
        .ok_or("the keychain does not say what its tables hold")?;
    let mut attributes: HashMap<u32, Vec<Attribute>> = HashMap::new();
    for record in records(bytes, described.1) {
        let (Some(table), Some(number)) =
            (number_of(bytes, record, 0), number_of(bytes, record, 1))
        else {
            continue;
        };
        let name = bytes_in(bytes, record, 3)
            .map(|name| {
                String::from_utf8_lossy(name)
                    .trim_end_matches('\0')
                    .to_string()
            })
            .filter(|name| !name.is_empty())
            .or_else(|| four(number))
            .unwrap_or_else(|| number.to_string());
        let format = number_of(bytes, record, 5).unwrap_or(6);
        attributes
            .entry(table)
            .or_default()
            .push(Attribute { name, format });
    }
    Ok((tables, attributes))
}

/// Reads a keychain of the older kind.
fn file(source: &SourceFile, bytes: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let (tables, attributes) = tables_of(bytes)?;
    for (id, place) in tables {
        // The tables of items: keys, passwords and certificates. The
        // rest describe the keychain itself.
        if !((0x0f..=0x11).contains(&id) || (id >= 0x8000_0000 && id != 0x8000_8000)) {
            continue;
        }
        let Some(described) = attributes.get(&id) else {
            continue;
        };
        for record in records(bytes, place) {
            let mut entry = blank(source, FIELDS);
            entry.insert("keychain".into(), json!("file"));
            entry.insert("record_type".into(), json!(type_of(id)));
            entry.insert("record_number".into(), json!(u32_at(bytes, record + 4)));
            entry.insert("data_size".into(), json!(u32_at(bytes, record + 16)));
            let mut values = Map::new();
            for (number, attribute) in described.iter().enumerate() {
                let Some(at) = value(bytes, record, number) else {
                    continue;
                };
                let read = match attribute.format {
                    // A number: of four letters, for some.
                    1 | 2 => u32_at(at, 0).filter(|number| *number != 0).map(|number| {
                        let lettered = matches!(attribute.name.as_str(), "crtr" | "type" | "ptcl");
                        lettered
                            .then(|| four(number))
                            .flatten()
                            .map_or(json!(number), |text| json!(text))
                    }),
                    5 => at.get(..16).and_then(date).map(|when| json!(when)),
                    _ => u32_at(at, 0)
                        .and_then(|size| at.get(4..4 + size as usize))
                        .map(text_or_hex),
                };
                let Some(read) = read.filter(|read| !read.is_null()) else {
                    continue;
                };
                match NAMED.iter().find(|(name, _)| *name == attribute.name) {
                    Some((_, field)) => entry.insert((*field).to_string(), read),
                    None => values.insert(attribute.name.clone(), read),
                };
            }
            if !values.is_empty() {
                entry.insert("values".into(), Value::Object(values));
            }
            entries.push(Value::Object(entry));
        }
    }
    Ok(())
}

/// When an item of the newer kind can be read.
fn protection(code: &str) -> String {
    let (when, here) = match code.strip_suffix('u') {
        Some(rest) => (rest, ", on this device only"),
        None => (code, ""),
    };
    let when = match when {
        "ak" => "when unlocked",
        "ck" => "after first unlock",
        "dk" => "always",
        "akp" => "when unlocked, with a passcode set",
        _ => return code.to_string(),
    };
    format!("{when}{here}")
}

fn seconds(cell: Option<&Cell>) -> Option<i64> {
    let seconds = match cell? {
        Cell::Real(seconds) => *seconds,
        Cell::Integer(seconds) => *seconds as f64,
        _ => return None,
    };
    (seconds != 0.0).then(|| mac_time(seconds)).flatten()
}

/// Reads a keychain of the newer kind.
fn database(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let tables = [
        ("genp", "generic_password"),
        ("inet", "internet_password"),
        ("cert", "certificate"),
        ("keys", "key"),
    ];
    if !tables.iter().any(|(table, _)| database.has_table(table)) {
        return Err("the database has none of a keychain's tables".into());
    }
    for (table, kind) in tables {
        if !database.has_table(table) {
            continue;
        }
        database.rows(table, &mut |row_id, row| {
            let mut entry = blank(source, FIELDS);
            entry.insert("keychain".into(), json!("database"));
            entry.insert("record_type".into(), json!(kind));
            entry.insert("record_number".into(), json!(row_id));
            entry.insert("created".into(), json!(seconds(row.cell("cdat"))));
            entry.insert("modified".into(), json!(seconds(row.cell("mdat"))));
            entry.insert("access_group".into(), json!(row.text("agrp")));
            entry.insert(
                "protection".into(),
                json!(row.text("pdmn").map(|code| protection(&code))),
            );
            entry.insert(
                "synchronised".into(),
                json!(row.integer("sync").map(|flag| flag != 0)),
            );
            entry.insert(
                "removed".into(),
                json!(row.integer("tomb").map(|flag| flag != 0)),
            );
            entry.insert(
                "view".into(),
                json!(row.text("vwht").filter(|view| !view.is_empty())),
            );
            entry.insert("uuid".into(), json!(row.text("UUID")));
            entry.insert("data_size".into(), json!(row.blob("data").map(<[u8]>::len)));
            // What a key or a place on the network is said to be, where
            // it is written as a number and not kept encrypted.
            let mut values = Map::new();
            for column in [
                "port", "ptcl", "kcls", "type", "bsiz", "esiz", "ctyp", "cenc",
            ] {
                if let Some(number) = row.integer(column).filter(|number| *number != 0) {
                    values.insert(column.to_string(), json!(number));
                }
            }
            if !values.is_empty() {
                entry.insert("values".into(), Value::Object(values));
            }
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

pub struct Keychain;

impl Parser for Keychain {
    fn artifact_id(&self) -> &'static str {
        "keychain"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources
            .iter()
            .filter(|source| !is_side_file(&source.original_path))
        {
            let bytes = bytes_of(source)?;
            let read = if bytes.starts_with(b"kych") {
                file(source, &bytes, &mut entries)
            } else {
                drop(bytes);
                match open_beside(sources, source)? {
                    Ok(opened) => database(source, &opened, &mut entries),
                    Err(why) => Err(why),
                }
            };
            if let Err(why) = read {
                let mut entry = blank(source, FIELDS);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sqlite::build::database as made_database;
    use crate::sqlite::Value as V;

    /// A value as a record holds it.
    pub(crate) enum A<'a> {
        Number(u32),
        Bytes(&'a [u8]),
        Date(&'a str),
        Nothing,
    }

    /// A record: its number, the size of its data, and its attributes.
    pub(crate) fn record(number: u32, data: &[u8], attributes: &[A<'_>]) -> Vec<u8> {
        let head = 24 + 4 * attributes.len();
        let mut places = Vec::new();
        let mut body = data.to_vec();
        body.resize(data.len().div_ceil(4) * 4, 0);
        for attribute in attributes {
            let place = (head + body.len()) as u32 | 1;
            match attribute {
                A::Nothing => {
                    places.push(0);
                    continue;
                }
                A::Number(value) => body.extend_from_slice(&value.to_be_bytes()),
                A::Bytes(bytes) => {
                    body.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    body.extend_from_slice(bytes);
                    body.resize(body.len().div_ceil(4) * 4, 0);
                }
                A::Date(text) => {
                    body.extend_from_slice(text.as_bytes());
                    body.push(0);
                }
            }
            places.push(place);
        }
        let mut out = Vec::new();
        for word in [
            (head + body.len()) as u32,
            number,
            0,
            0,
            data.len() as u32,
            0,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        places
            .iter()
            .for_each(|place| out.extend_from_slice(&place.to_be_bytes()));
        out.extend_from_slice(&body);
        out
    }

    pub(crate) fn table(id: u32, records: &[Vec<u8>]) -> Vec<u8> {
        // One slot more than there are records, left free.
        let head = 28 + 4 * (records.len() + 1);
        let mut out = Vec::new();
        let size: usize = head + records.iter().map(Vec::len).sum::<usize>();
        for word in [
            size as u32,
            id,
            records.len() as u32,
            head as u32,
            0,
            0,
            records.len() as u32 + 1,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        let mut at = head;
        for made in records {
            out.extend_from_slice(&(at as u32).to_be_bytes());
            at += made.len();
        }
        out.extend_from_slice(&5u32.to_be_bytes());
        records.iter().for_each(|made| out.extend_from_slice(made));
        out
    }

    pub(crate) fn keychain(tables: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"kych".to_vec();
        for word in [0x0001_0000u32, 16, 20, 0] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        let head = 8 + 4 * tables.len();
        let size: usize = head + tables.iter().map(Vec::len).sum::<usize>();
        out.extend_from_slice(&(size as u32).to_be_bytes());
        out.extend_from_slice(&(tables.len() as u32).to_be_bytes());
        let mut at = head;
        for made in tables {
            out.extend_from_slice(&(at as u32).to_be_bytes());
            at += made.len();
        }
        tables.iter().for_each(|made| out.extend_from_slice(made));
        out
    }

    /// What says a table has an attribute: by four letters or by name.
    pub(crate) fn says(table: u32, name: &str, format: u32) -> Vec<u8> {
        let lettered = name.len() == 4 && name != "Port";
        let number = if lettered {
            u32::from_be_bytes(name.as_bytes().try_into().unwrap())
        } else {
            7
        };
        let named = if lettered {
            A::Nothing
        } else {
            A::Bytes(name.as_bytes())
        };
        record(
            0,
            b"",
            &[
                A::Number(table),
                A::Number(number),
                A::Number(2),
                named,
                A::Nothing,
                A::Number(format),
            ],
        )
    }

    #[test]
    fn an_older_keychain_gives_each_item_and_not_its_secret() {
        const INTERNET: u32 = 0x8000_0002;
        let schema: Vec<Vec<u8>> = [
            ("cdat", 5),
            ("mdat", 5),
            ("PrintName", 6),
            ("acct", 6),
            ("srvr", 6),
            ("ptcl", 2),
            ("port", 2),
            ("nega", 1),
            ("gena", 6),
        ]
        .iter()
        .map(|(name, format)| says(INTERNET, name, *format))
        .collect();
        let items = table(
            INTERNET,
            &[record(
                9,
                b"what is kept secret",
                &[
                    A::Date("20231114221320Z"),
                    A::Nothing,
                    A::Bytes(b"example.com (ada)"),
                    A::Bytes(b"ada@example.com"),
                    A::Bytes(b"example.com"),
                    A::Number(u32::from_be_bytes(*b"htps")),
                    A::Number(443),
                    A::Number(0),
                    A::Bytes(&[0xde, 0xad, 0x00, 0x01]),
                ],
            )],
        );
        let about = table(0x8000_8000, &[record(0, b"about the keychain", &[])]);
        let made = keychain(&[table(2, &schema), items, about]);
        let place = "/Users/ada/Library/Keychains/login.keychain-db";
        let entries = Keychain
            .parse(&[SourceFile::from_bytes(place, made)])
            .unwrap();
        crate::assert_declared_fields("keychain", Keychain.fields(), &entries);
        assert_eq!(entries.len(), 1);
        let item = &entries[0];
        assert_eq!(
            (&item["keychain"], &item["record_type"]),
            (&json!("file"), &json!("internet_password"))
        );
        assert_eq!(
            (&item["record_number"], &item["data_size"]),
            (&json!(9), &json!(19))
        );
        assert_eq!(
            (&item["name"], &item["account"]),
            (&json!("example.com (ada)"), &json!("ada@example.com"))
        );
        assert_eq!(
            (&item["server"], &item["protocol"], &item["port"]),
            (&json!("example.com"), &json!("htps"), &json!(443))
        );
        assert_eq!(
            (&item["created"], &item["modified"]),
            (&json!(1_700_000_000_000_i64), &Value::Null)
        );
        assert_eq!(
            (&item["values"], &item["username"]),
            (&json!({"gena": "DEAD0001"}), &json!("ada"))
        );
        assert!(!item.to_string().contains("secret"));
    }

    #[test]
    fn a_newer_keychain_gives_what_is_not_encrypted() {
        let n = V::Null;
        let t = |text: &str| V::Text(text.to_string());
        let made = made_database(&[(
            "genp",
            "CREATE TABLE genp(rowid INTEGER PRIMARY KEY, cdat REAL, mdat REAL, acct BLOB, data BLOB, agrp TEXT, pdmn TEXT, sync INTEGER, tomb INTEGER, vwht TEXT, UUID TEXT)",
            vec![(
                4,
                vec![
                    n.clone(),
                    V::Real(721_692_800.0),
                    V::Real(721_692_860.5),
                    V::Blob(vec![7; 20]),
                    V::Blob(vec![1; 300]),
                    t("com.example.mail"),
                    t("cku"),
                    V::Integer(1),
                    V::Integer(0),
                    t("Home"),
                    t("AB-12"),
                ],
            )],
        )]);
        let place = "/Users/ada/Library/Keychains/AB-12/keychain-2.db";
        let other = SourceFile::from_bytes(
            "/Users/ada/Library/Keychains/odd.keychain-db",
            b"neither kind".to_vec(),
        );
        let entries = Keychain
            .parse(&[SourceFile::from_bytes(place, made), other])
            .unwrap();
        crate::assert_declared_fields("keychain", Keychain.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let item = &entries[0];
        assert_eq!(
            (
                &item["keychain"],
                &item["record_type"],
                &item["record_number"]
            ),
            (&json!("database"), &json!("generic_password"), &json!(4))
        );
        assert_eq!(
            (&item["created"], &item["modified"]),
            (
                &json!(mac_time(721_692_800.0)),
                &json!(mac_time(721_692_860.5))
            )
        );
        assert_eq!(
            (&item["access_group"], &item["protection"]),
            (
                &json!("com.example.mail"),
                &json!("after first unlock, on this device only")
            )
        );
        assert_eq!(
            (&item["synchronised"], &item["removed"], &item["view"]),
            (&json!(true), &json!(false), &json!("Home"))
        );
        assert_eq!(
            (&item["uuid"], &item["data_size"], &item["account"]),
            (&json!("AB-12"), &json!(300), &Value::Null)
        );
        assert!(entries[1]["error"].is_string());
    }

    #[test]
    fn dates_and_letters_are_read() {
        assert_eq!(date(b"20231114221320Z\0"), Some(1_700_000_000_000));
        assert_eq!(date(b"19700101000000Z\0"), Some(0));
        assert_eq!(date(b"20240229120000Z\0"), Some(1_709_208_000_000));
        assert_eq!(date(b"2023111422132"), None);
        assert_eq!(date(b"20231314221320Z\0"), None);
        assert_eq!(four(u32::from_be_bytes(*b"smb ")), Some("smb".into()));
        assert_eq!(four(443), None);
        assert_eq!(protection("dk"), "always");
        assert_eq!(protection("zz"), "zz");
    }

    /// Reads the keychains `FS_KEYCHAIN` names (separated by `:`) and prints counts.
    #[test]
    #[ignore]
    fn real() {
        let Ok(paths) = std::env::var("FS_KEYCHAIN") else {
            return;
        };
        let sources: Vec<SourceFile> = paths
            .split(':')
            .map(|path| {
                SourceFile::from_bytes(
                    format!(
                        "/Users/ada/Library/Keychains/{}",
                        path.rsplit('/').next().unwrap()
                    ),
                    std::fs::read(path).unwrap(),
                )
            })
            .collect();
        let entries = Keychain.parse(&sources).unwrap();
        crate::assert_declared_fields("keychain", Keychain.fields(), &entries);
        let mut kinds: HashMap<String, u64> = HashMap::new();
        let mut filled: HashMap<String, u64> = HashMap::new();
        let mut keys: HashMap<String, u64> = HashMap::new();
        for entry in &entries {
            let kind = format!(
                "{} {} {}",
                crate::mac_startup::file_name(entry["source"].as_str().unwrap()),
                entry["keychain"].as_str().unwrap_or("?"),
                entry["record_type"].as_str().unwrap_or("?")
            );
            *kinds.entry(kind).or_default() += 1;
            for (field, value) in entry.as_object().unwrap() {
                if !value.is_null() {
                    *filled.entry(field.clone()).or_default() += 1;
                }
            }
            for key in entry["values"]
                .as_object()
                .into_iter()
                .flat_map(|values| values.keys())
            {
                *keys.entry(key.clone()).or_default() += 1;
            }
        }
        let sorted = |map: HashMap<String, u64>| {
            let mut list: Vec<_> = map.into_iter().collect();
            list.sort();
            list
        };
        println!(
            "entries {}\n  {:?}\n  {:?}\n  {:?}",
            entries.len(),
            sorted(kinds),
            sorted(filled),
            sorted(keys)
        );
    }
}
