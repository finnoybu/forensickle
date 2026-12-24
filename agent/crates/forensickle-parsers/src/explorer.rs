//! What each user typed into Explorer: paths in the address bar, and words
//! in the search box.
//!
//! Both are kept in the user's own hive, under
//! `Software\Microsoft\Windows\CurrentVersion\Explorer`, and both are things
//! a person did by hand: nothing puts an entry here but typing.
//!
//! `typed_paths` reads `TypedPaths`: the last 25 paths typed or pasted into
//! Explorer's address bar and entered, `url1` the most recent. A folder
//! reached by clicking is not here.
//!
//! `word_wheel_query` reads `WordWheelQuery`: the words searched for in
//! Explorer's search box. Each is a numbered value, and `MRUListEx` beside
//! them gives the order they were last used in. Windows 10 also keeps a
//! list of the same kind in a key under it, named with an identifier for
//! where the search was made; each such key is read as a list of its own,
//! and `key_path` says which list an entry is from.
//!
//! The registry keeps one time for a key, not one for each value: when the
//! key was last written. That is when the most recent entry was made, and
//! says nothing of when the others were.
//!
//! Fields of both:
//!   source, hive_state   the hive the entry was read from, and whether its
//!                        logs had to be replayed
//!   user, user_sid       whose hive it is
//!   key_path             the key, from the hive's root
//!   key_last_write       when the key was last written, UTC epoch ms
//!   value_name           the value, as stored
//!   last_used            the key's last write, for the most recent entry
//!                        only: the one time that can be tied to an entry
//!
//! and then, for typed_paths:
//!   position             the number in the value's name: 1 is the most
//!                        recent
//!   path                 what was typed
//!
//! and for word_wheel_query:
//!   mru_position         the entry's place in `MRUListEx`, as the registry
//!                        counts it: 0 is the most recent. Empty for an
//!                        entry the list does not name
//!   term                 what was searched for

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Hive};
use crate::run_keys::{profile_owners, HiveKind, Place};
use crate::services::{utf16, windows_folder};
use crate::{ParseError, Parser, SourceFile};

/// A user's hive among the sources, with whose it is.
pub(crate) struct UserHive<'a> {
    pub(crate) source: &'a SourceFile,
    pub(crate) hive: Hive,
    pub(crate) place: Place,
    pub(crate) sid: Option<String>,
}

impl UserHive<'_> {
    /// The fields every entry from a user's hive begins with, and the
    /// rest of an artifact's fields empty.
    pub(crate) fn entry(&self, fields: &[&str]) -> Map<String, Value> {
        let mut entry = Map::new();
        for field in fields {
            entry.insert(field.to_string(), Value::Null);
        }
        entry.insert("source".into(), json!(self.source.original_path));
        entry.insert("hive_state".into(), json!(hive_state(&self.hive)));
        entry.insert("user".into(), json!(self.place.user));
        entry.insert("user_sid".into(), json!(self.sid));
        entry
    }

    pub(crate) fn malformed(&self, e: hive::HiveError) -> ParseError {
        ParseError::Malformed(format!("{}: {e}", self.source.original_path))
    }
}

/// Every user's hive among the sources. Each account's SID comes from the
/// machine's list of profiles, where SOFTWARE is among the sources too.
pub(crate) fn user_hives(sources: &[SourceFile]) -> Result<Vec<UserHive<'_>>, ParseError> {
    let windows = sources
        .iter()
        .find_map(|source| windows_folder(&source.original_path));
    let hives = load_hives(sources)?;
    let mut owners = HashMap::new();
    for (source, hive) in &hives {
        if Place::of(&source.original_path, windows.as_deref()).kind == HiveKind::Software {
            owners.extend(profile_owners(hive, windows.as_deref()));
        }
    }
    let mut found = Vec::new();
    for (source, hive) in hives {
        let mut place = Place::of(&source.original_path, windows.as_deref());
        // A user's second hive, kept deeper in the profile.
        if let Some(profile) = classes_profile(&source.original_path) {
            place.kind = HiveKind::User;
            place.user = profile.rsplit('\\').next().map(str::to_string);
            place.profile = Some(profile);
        }
        if place.kind != HiveKind::User {
            continue;
        }
        let sid = place
            .profile
            .as_ref()
            .and_then(|profile| owners.get(&profile.to_lowercase()))
            .cloned()
            .or_else(|| place.system_account.map(str::to_string));
        found.push(UserHive {
            source,
            hive,
            place,
            sid,
        });
    }
    Ok(found)
}

/// The profile folder a `UsrClass.dat` belongs to:
/// `C:\Users\analyst\AppData\Local\Microsoft\Windows\UsrClass.dat` gives
/// `C:\Users\analyst`.
pub(crate) fn classes_profile(hive_path: &str) -> Option<String> {
    const TAIL: &str = r"\appdata\local\microsoft\windows\usrclass.dat";
    let path = hive_path.replace('/', "\\");
    let lower = path.to_ascii_lowercase();
    lower
        .ends_with(TAIL)
        .then(|| path[..path.len() - TAIL.len()].to_string())
}

pub struct TypedPaths;

const TYPED_PATHS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths";

impl Parser for TypedPaths {
    fn artifact_id(&self) -> &'static str {
        "typed_paths"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "user",
            "user_sid",
            "key_path",
            "key_last_write",
            "value_name",
            "position",
            "path",
            "last_used",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let Some(key) = user.hive.open(TYPED_PATHS).map_err(|e| user.malformed(e))? else {
                continue;
            };
            let written = key.last_write();
            let mut found: Vec<(Option<u64>, hive::Value)> = key
                .values()
                .map_err(|e| user.malformed(e))?
                .into_iter()
                .map(|value| {
                    let lower = value.name.to_ascii_lowercase();
                    let position = lower.strip_prefix("url").and_then(|n| n.parse().ok());
                    (position, value)
                })
                .collect();
            found.sort_by_key(|(position, _)| position.unwrap_or(u64::MAX));
            for (position, value) in found {
                entries.push(json!({
                    "source": user.source.original_path,
                    "hive_state": hive_state(&user.hive),
                    "user": user.place.user,
                    "user_sid": user.sid,
                    "key_path": TYPED_PATHS,
                    "key_last_write": written,
                    "value_name": value.name,
                    "position": position,
                    "path": value.string(),
                    "last_used": (position == Some(1)).then_some(written),
                }));
            }
        }
        Ok(entries)
    }
}

pub struct WordWheelQuery;

const WORD_WHEEL: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery";

impl Parser for WordWheelQuery {
    fn artifact_id(&self) -> &'static str {
        "word_wheel_query"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "user",
            "user_sid",
            "key_path",
            "key_last_write",
            "value_name",
            "mru_position",
            "term",
            "last_used",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let Some(main) = user.hive.open(WORD_WHEEL).map_err(|e| user.malformed(e))? else {
                continue;
            };
            // The key, and any keys under it: Windows 10 keeps a list of
            // its own in a key named for where the search was made.
            let mut keys = vec![(WORD_WHEEL.to_string(), main)];
            for under in main.subkeys().map_err(|e| user.malformed(e))? {
                keys.push((format!("{WORD_WHEEL}\\{}", under.name()), under));
            }
            for (key_path, key) in keys {
                let written = key.last_write();
                let values = key.values().map_err(|e| user.malformed(e))?;
                let order = values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case("MRUListEx"))
                    .map(|value| mru_order(&value.data))
                    .unwrap_or_default();
                let mut found: Vec<(Option<usize>, &hive::Value)> = values
                    .iter()
                    .filter(|value| !value.name.eq_ignore_ascii_case("MRUListEx"))
                    .map(|value| {
                        let position =
                            value.name.parse::<u32>().ok().and_then(|number| {
                                order.iter().position(|listed| *listed == number)
                            });
                        (position, value)
                    })
                    .collect();
                found.sort_by_key(|(position, _)| position.unwrap_or(usize::MAX));
                for (position, value) in found {
                    // Stored as text in a binary value, with its terminator.
                    let term = utf16(&value.data);
                    entries.push(json!({
                        "source": user.source.original_path,
                        "hive_state": hive_state(&user.hive),
                        "user": user.place.user,
                        "user_sid": user.sid,
                        "key_path": key_path,
                        "key_last_write": written,
                        "value_name": value.name,
                        "mru_position": position,
                        "term": term.trim_end_matches('\0'),
                        "last_used": (position == Some(0)).then_some(written),
                    }));
                }
            }
        }
        Ok(entries)
    }
}

/// The order a key's numbered values were last used in, most recent first,
/// from its `MRUListEx`: 32-bit numbers ended by one of all ones.
pub(crate) fn mru_order(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .take_while(|number| *number != u32::MAX)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn wide(text: &str) -> Vec<u8> {
        let mut text = text.to_string();
        text.push('\0');
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let typed = [
            b.value("url2", Data::Text(r"C:\Users\analyst\Downloads")),
            b.value("url1", Data::Text(r"\\fileserver\finance$")),
            b.value("url10", Data::Text(r"D:\")),
        ];
        let typed = b.key("TypedPaths", MARCH, &typed, &[]);
        let mut order = Vec::new();
        for number in [2u32, 0, u32::MAX] {
            order.extend(number.to_le_bytes());
        }
        let searched = [
            b.value("0", Data::Raw(3, wide("passwords"))),
            b.value("1", Data::Raw(3, wide("old term"))),
            b.value("2", Data::Raw(3, wide("vpn config"))),
            b.value("MRUListEx", Data::Raw(3, order)),
        ];
        let mut first = Vec::new();
        for number in [0u32, u32::MAX] {
            first.extend(number.to_le_bytes());
        }
        let elsewhere = [
            b.value("0", Data::Raw(3, wide("invoice"))),
            b.value("MRUListEx", Data::Raw(3, first)),
        ];
        let elsewhere = b.key(
            "{00000000-0000-0000-0000-000000000001}",
            MARCH,
            &elsewhere,
            &[],
        );
        let searched = b.key("WordWheelQuery", MARCH, &searched, &[elsewhere]);
        let explorer = b.key("Explorer", 0, &[], &[typed, searched]);
        let software = TYPED_PATHS
            .rsplit('\\')
            .skip(2)
            .fold(explorer, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn typed_paths_come_most_recent_first() {
        let entries = TypedPaths.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("typed_paths", TypedPaths.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| (e["position"].as_u64().unwrap(), e["path"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            vec![
                (1, r"\\fileserver\finance$"),
                (2, r"C:\Users\analyst\Downloads"),
                (10, r"D:\"),
            ]
        );
        assert_eq!(entries[0]["user"], "analyst");
        assert_eq!(entries[0]["key_last_write"], MARCH_MS);
        assert_eq!(entries[0]["last_used"], MARCH_MS);
        assert_eq!(entries[1]["last_used"], Value::Null);
        assert_eq!(entries[0]["key_path"], TYPED_PATHS);
    }

    #[test]
    fn searches_are_ordered_by_the_list_beside_them() {
        let entries = WordWheelQuery.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("word_wheel_query", WordWheelQuery.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["mru_position"].as_u64(),
                    e["value_name"].as_str().unwrap(),
                    e["term"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            vec![
                (Some(0), "2", "vpn config"),
                (Some(1), "0", "passwords"),
                // Not in the list: its place in the order is not known.
                (None, "1", "old term"),
                // The list in a key under it, in an order of its own.
                (Some(0), "0", "invoice"),
            ]
        );
        assert_eq!(entries[2]["key_path"], WORD_WHEEL);
        assert_eq!(
            entries[3]["key_path"],
            format!("{WORD_WHEEL}\\{{00000000-0000-0000-0000-000000000001}}")
        );
        assert_eq!(entries[3]["last_used"], MARCH_MS);
        assert_eq!(entries[0]["last_used"], MARCH_MS);
        assert_eq!(entries[1]["last_used"], Value::Null);
        assert_eq!(
            mru_order(&[1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 9, 0, 0, 0]),
            vec![1]
        );
    }

    #[test]
    fn a_hive_without_the_keys_has_no_entries() {
        let mut b = Builder::new();
        let root = b.key("ROOT", 0, &[], &[]);
        let empty = SourceFile::from_bytes(r"C:\Users\new\NTUSER.DAT", b.finish(root, 1, 1));
        assert!(TypedPaths
            .parse(std::slice::from_ref(&empty))
            .unwrap()
            .is_empty());
        assert!(WordWheelQuery.parse(&[empty]).unwrap().is_empty());
    }
}
