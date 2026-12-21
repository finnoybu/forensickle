//! What pages kept in a Chromium browser's session storage: the values a
//! page's scripts set with `sessionStorage`, which live as long as the
//! tab and which the browser writes to disk so that a tab can be
//! restored. Chrome, Edge, Brave, Opera, Arc and Vivaldi keep it the
//! same way, in a LevelDB store named `Session Storage` in each profile
//! (see `leveldb` and `web_storage`). What is there is what pages were
//! open lately and what they were doing: a shopping basket, a form half
//! filled, a token, the step of a sign-in.
//!
//! `browser_session_storage`: one entry for each value of each tab's
//! map, as the store last had it. A value the store removed is not
//! given; a map a namespace no longer names is given with no session.
//!   source               the store's folder
//!   username, user_sid, browser, profile
//!   session              the id of the browsing session the map belongs
//!                        to; several where sessions were cloned from
//!                        one another
//!   site                 the origin the values belong to
//!   map                  the map's number in the store
//!   name, value          as the page set them
//!   sequence             the record's place in the store's order of
//!                        writing, so later values can be told from earlier
//!   error

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::browser_data::begin;
use crate::leveldb;
use crate::lnk::bytes_of;
use crate::web_storage::{session_key, utf16, SessionKey};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source", "username", "user_sid", "browser", "profile", "session", "site", "map", "name",
    "value", "sequence", "error",
];

/// The folder a store's file is in.
fn folder_of(path: &str) -> String {
    path.rsplit_once(['\\', '/'])
        .map(|(folder, _)| folder.to_string())
        .unwrap_or_default()
}

/// The profile a store belongs to: the folder the store's folder is in.
fn profile_of(folder: &str) -> Option<String> {
    folder_of(folder)
        .rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// A value as UTF-16, low byte first, which is how the browser writes
/// one; one of odd length is taken as bytes.
fn value_text(bytes: &[u8]) -> String {
    if bytes.len() % 2 == 0 {
        utf16(bytes, false)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

pub struct BrowserSessionStorage;

impl Parser for BrowserSessionStorage {
    fn artifact_id(&self) -> &'static str {
        "browser_session_storage"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut stores: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (number, source) in sources.iter().enumerate() {
            if leveldb::kind(&source.original_path).is_some() {
                stores
                    .entry(folder_of(&source.original_path))
                    .or_default()
                    .push(number);
            }
        }
        let mut entries = Vec::new();
        for (folder, files) in stores {
            // Each key's latest record, by the store's own order.
            let mut latest: BTreeMap<Vec<u8>, (u64, Option<Vec<u8>>)> = BTreeMap::new();
            let first = &sources[files[0]];
            for file in &files {
                let source = &sources[*file];
                let Some(kind) = leveldb::kind(&source.original_path) else {
                    continue;
                };
                let read = bytes_of(source)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        leveldb::records(&bytes, kind, &mut |record| {
                            let newer = latest
                                .get(&record.key)
                                .is_none_or(|(sequence, _)| record.sequence >= *sequence);
                            if newer {
                                latest.insert(record.key, (record.sequence, record.value));
                            }
                        })
                        .map_err(|e| format!("not read to its end: {}", e.0))
                    });
                if let Err(reason) = read {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("source".into(), json!(folder));
                    entry.insert("profile".into(), json!(profile_of(&folder)));
                    entry.insert("error".into(), json!(reason));
                    entries.push(Value::Object(entry));
                }
            }
            // The sessions and sites each map belongs to.
            let mut named: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            for (key, (_, value)) in &latest {
                if let (SessionKey::Namespace { session, site }, Some(value)) =
                    (session_key(key), value)
                {
                    let map = String::from_utf8_lossy(value).into_owned();
                    named
                        .entry(map)
                        .or_default()
                        .push((session.clone(), site.clone()));
                }
            }
            for (key, (sequence, value)) in &latest {
                let (SessionKey::Item { map, name }, Some(value)) = (session_key(key), value)
                else {
                    continue;
                };
                let mut entry = begin(first, FIELDS);
                entry.insert("source".into(), json!(folder));
                entry.insert("profile".into(), json!(profile_of(&folder)));
                let owners = named.get(&map);
                let sessions: Vec<&str> = owners
                    .map(|list| list.iter().map(|(session, _)| session.as_str()).collect())
                    .unwrap_or_default();
                entry.insert(
                    "session".into(),
                    json!(match sessions.len() {
                        0 => Value::Null,
                        1 => json!(sessions[0]),
                        _ => json!(sessions),
                    }),
                );
                entry.insert(
                    "site".into(),
                    json!(owners.and_then(|list| list.first().map(|(_, site)| site.as_str()))),
                );
                entry.insert("map".into(), json!(map));
                entry.insert("name".into(), json!(name));
                entry.insert("value".into(), json!(value_text(value)));
                entry.insert("sequence".into(), json!(sequence));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leveldb::made_up::log;
    use crate::web_storage::made_up::wide;

    #[test]
    fn each_value_of_a_tab_is_an_entry_with_its_session_and_site() {
        let session = "0a1b2c3d-0000-1111-2222-333344445555";
        let namespace = format!("namespace-{session}-https://shop.example/");
        let basket = wide("{\"items\":2}", false);
        let records: Vec<(&[u8], Option<&[u8]>)> = vec![
            (namespace.as_bytes(), Some(b"7")),
            (
                b"map-7-\x62\x00\x61\x00\x73\x00\x6b\x00\x65\x00\x74\x00",
                Some(&basket),
            ),
            (b"map-7-\x73\x00\x74\x00\x65\x00\x70\x00", Some(b"\x31\x00")),
            (b"map-7-\x73\x00\x74\x00\x65\x00\x70\x00", Some(b"\x32\x00")),
            (b"map-7-\x67\x00\x6f\x00\x6e\x00\x65\x00", None),
            (b"map-9-\x78\x00", Some(b"\x79\x00")),
            (b"version", Some(b"1")),
        ];
        let bytes = log(1, &records);
        let entries = BrowserSessionStorage
            .parse(&[
                SourceFile::from_bytes(
                    "/Users/ada/Library/Application Support/Google/Chrome/Default/Session Storage/000003.log",
                    bytes,
                ),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Application Support/Google/Chrome/Default/Session Storage/CURRENT",
                    b"MANIFEST-000002\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "browser_session_storage",
            BrowserSessionStorage.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(
            (
                &first["browser"],
                &first["profile"],
                &first["username"],
                &first["session"]
            ),
            (
                &json!("chrome"),
                &json!("Default"),
                &json!("ada"),
                &json!(session)
            )
        );
        assert_eq!(
            (
                &first["site"],
                &first["map"],
                &first["name"],
                &first["value"]
            ),
            (
                &json!("https://shop.example/"),
                &json!("7"),
                &json!("basket"),
                &json!("{\"items\":2}")
            )
        );
        assert_eq!(
            (
                &entries[1]["name"],
                &entries[1]["value"],
                &entries[1]["sequence"]
            ),
            (&json!("step"), &json!("2"), &json!(4))
        );
        assert_eq!(
            (
                &entries[2]["map"],
                &entries[2]["session"],
                &entries[2]["value"]
            ),
            (&json!("9"), &Value::Null, &json!("y"))
        );
    }
}
