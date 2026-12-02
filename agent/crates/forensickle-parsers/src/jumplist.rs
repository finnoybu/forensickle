//! Jump lists: what each application's taskbar button remembers.
//!
//! Right-click a program on the taskbar and Windows shows the files it
//! opened lately and the ones pinned there. Windows keeps that list itself,
//! one file per application for each user, and goes on keeping it whether
//! or not anyone ever looks: so it is a record of which files a user opened
//! with which program, in what order, how often and when, that survives
//! the files themselves.
//!
//! There are two kinds. An automatic list (`AutomaticDestinations`) is
//! kept by Windows: a compound file holding one shortcut for each file,
//! and a table (`DestList`) saying for each when it was last opened, how
//! many times, whether it is pinned, and on which machine. A custom list
//! (`CustomDestinations`) is written by the program: shortcuts one after
//! another in categories the program names, such as a browser's "Most
//! visited" and its tasks.
//!
//! One entry for each file in a list. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                      the jump list file
//!   list               `automatic` or `custom`
//!   app_id             the application, by the identifier in the file's
//!                      name. Windows makes it from the program's path or
//!                      the name the program gives its windows
//!   entry              which shortcut in the file: for an automatic list
//!                      the name of its stream (the entry number in
//!                      hexadecimal), for a custom list where it starts,
//!                      as `0x...`
//! for an automatic list, from the table:
//!   destlist_version   1 for Windows 7 and 8, 3 and up for Windows 10 on
//!   entry_number       the number the table gives the entry
//!   mru_position       0 for the most recently used, counting up
//!   last_used          when the file was last opened with the program
//!   interaction_count  how many times, where the table counts (Windows 10
//!                      on)
//!   access_count       the table's own running score for the entry
//!   pinned             true if the user pinned it to the list
//!   pin_position       where among the pinned ones, from 0
//!   hostname           the NetBIOS name of the machine the file was on
//!   entry_path         the file's path as the table has it
//!   entry_volume_droid, entry_file_droid, entry_volume_droid_birth,
//!   entry_file_droid_birth
//!                      link tracking's identifiers, as the table has them
//!   entry_mac_address, entry_created
//!                      the network card address and the time in the
//!                      file's identifier
//! for a custom list:
//!   category           the category the shortcut is under: the name the
//!                      program gave it, or `frequent`, `recent`, `tasks`
//! and for the shortcut itself the fields of `lnk::LINK_FIELDS`, then
//! `on_disk_*` for the file at `target_path` now.
//!
//! An entry in the table with no shortcut of its own is reported with the
//! shortcut's fields empty, and a shortcut the table does not mention with
//! the table's fields empty. A file that cannot be read at all is one
//! entry with `error`.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::lnk::{self, Link, FILE_FIELDS, LINK_FIELDS, USER_FILE_HASH_LIMIT};
use crate::mft::guid;
use crate::{blank_on_disk, cfb, OnDisk, ParseError, Parser, SourceFile};

pub struct JumpLists;

const OWN_FIELDS: [&str; 19] = [
    "list",
    "app_id",
    "entry",
    "destlist_version",
    "entry_number",
    "mru_position",
    "last_used",
    "interaction_count",
    "access_count",
    "pinned",
    "pin_position",
    "hostname",
    "entry_path",
    "entry_volume_droid",
    "entry_file_droid",
    "entry_volume_droid_birth",
    "entry_file_droid_birth",
    "entry_mac_address",
    "entry_created",
];

const FIELDS: [&str; 81] = {
    let mut fields = [""; 81];
    let mut at = 0;
    let groups: [&[&str]; 4] = [
        &FILE_FIELDS,
        &OWN_FIELDS,
        &LINK_FIELDS,
        &crate::ON_DISK_FIELDS,
    ];
    let mut group = 0;
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            fields[at] = groups[group][index];
            at += 1;
            index += 1;
        }
        group += 1;
    }
    // The category takes the place of nothing: it is the last of the list.
    fields[at] = "category";
    fields
};

impl Parser for JumpLists {
    fn artifact_id(&self) -> &'static str {
        "jumplist"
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
            let data = lnk::bytes_of(source)?;
            let name = source.original_path.to_ascii_lowercase();
            let custom = name.ends_with(".customdestinations-ms");
            let found = if custom {
                custom_list(&data)
            } else {
                automatic_list(&data)
            };
            let app_id = source
                .original_path
                .rsplit(['\\', '/'])
                .next()
                .and_then(|file| file.split('.').next())
                .map(str::to_ascii_lowercase);
            let whole = |row: Row| {
                let mut entry = lnk::file_fields(source);
                entry.insert(
                    "list".into(),
                    json!(if custom { "custom" } else { "automatic" }),
                );
                entry.insert("app_id".into(), json!(app_id));
                row.insert(&mut entry);
                blank_on_disk(&mut entry);
                Value::Object(entry)
            };
            match found {
                Ok(rows) => entries.extend(rows.into_iter().map(whole)),
                Err(reason) => entries.push(whole(Row {
                    link: Some(Link {
                        error: Some(reason),
                        ..Link::default()
                    }),
                    ..Row::default()
                })),
            }
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "target_path",
                modified: Some("target_modified"),
                size: Some("target_size"),
                sha1: None,
                packages: false,
                hash_limit: Some(USER_FILE_HASH_LIMIT),
                size_low_32: true,
            }],
            ..crate::Endpoint::default()
        }
    }
}

/// One file in a list: what the table says of it, and its shortcut.
#[derive(Default)]
struct Row {
    entry: Option<String>,
    table: Option<Listed>,
    category: Option<String>,
    link: Option<Link>,
}

/// What an automatic list's table says of one entry.
#[derive(Debug, Default, Clone, PartialEq)]
struct Listed {
    version: u32,
    entry_number: u32,
    mru_position: u32,
    last_used: Option<i64>,
    interaction_count: Option<u32>,
    access_count: f32,
    pin_status: i32,
    hostname: String,
    path: String,
    droids: [Option<String>; 4],
    mac_address: Option<String>,
    created: Option<i64>,
}

impl Row {
    fn insert(self, entry: &mut Map<String, Value>) {
        let table = self.table.as_ref();
        let pinned = table.map(|t| t.pin_status >= 0);
        entry.insert("entry".into(), json!(self.entry));
        entry.insert("destlist_version".into(), json!(table.map(|t| t.version)));
        entry.insert("entry_number".into(), json!(table.map(|t| t.entry_number)));
        entry.insert("mru_position".into(), json!(table.map(|t| t.mru_position)));
        entry.insert("last_used".into(), json!(table.and_then(|t| t.last_used)));
        entry.insert(
            "interaction_count".into(),
            json!(table.and_then(|t| t.interaction_count)),
        );
        entry.insert("access_count".into(), json!(table.map(|t| t.access_count)));
        entry.insert("pinned".into(), json!(pinned));
        entry.insert(
            "pin_position".into(),
            json!(table.map(|t| t.pin_status).filter(|status| *status >= 0)),
        );
        entry.insert("hostname".into(), json!(table.map(|t| &t.hostname)));
        entry.insert("entry_path".into(), json!(table.map(|t| &t.path)));
        for (index, name) in [
            "entry_volume_droid",
            "entry_file_droid",
            "entry_volume_droid_birth",
            "entry_file_droid_birth",
        ]
        .into_iter()
        .enumerate()
        {
            entry.insert(
                name.into(),
                json!(table.and_then(|t| t.droids[index].as_ref())),
            );
        }
        entry.insert(
            "entry_mac_address".into(),
            json!(table.and_then(|t| t.mac_address.as_ref())),
        );
        entry.insert("entry_created".into(), json!(table.and_then(|t| t.created)));
        self.link.unwrap_or_default().insert(entry);
        entry.insert("category".into(), json!(self.category));
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn wide(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The table of an automatic list: a header, then an entry for each file,
/// most recently used first.
fn dest_list(data: &[u8]) -> Vec<Listed> {
    let mut out = Vec::new();
    let Some(version) = u32_at(data, 0) else {
        return out;
    };
    let count = u32_at(data, 4).unwrap_or(0) as usize;
    // Where the count of the path's characters is depends on the version.
    let path_at = if version == 1 { 112 } else { 128 };
    let mut at = 32;
    // The first version's table can be longer than its entries; later ones
    // end where their entries do.
    while version != 1 || out.len() < count {
        let Some(chars) = u16_at(data, at + path_at).map(|chars| chars as usize) else {
            break;
        };
        let size = path_at + 2 + chars * 2;
        let Some(raw) = data.get(at..at + size) else {
            break;
        };
        let none_if_empty =
            |id: Option<String>| id.filter(|id| id != "00000000-0000-0000-0000-000000000000");
        let droid = |from: usize| none_if_empty(guid(&raw[from..]));
        let from_droid = lnk::droid_time_and_mac(&raw[24..40]);
        // The name is a byte to a character, or two: the second byte tells.
        let hostname = if raw[73] == 0 {
            wide(&raw[72..88])
        } else {
            raw[72..88]
                .iter()
                .take_while(|b| **b != 0)
                .map(|&b| b as char)
                .collect()
        };
        let ticks = u64::from_le_bytes(raw[100..108].try_into().unwrap());
        out.push(Listed {
            version,
            entry_number: u32_at(raw, 88).unwrap_or(0),
            mru_position: out.len() as u32,
            last_used: (ticks != 0).then(|| filetime_ms(ticks)),
            interaction_count: (version != 1).then(|| u32_at(raw, 116)).flatten(),
            access_count: f32::from_le_bytes(raw[96..100].try_into().unwrap()),
            pin_status: u32_at(raw, 108).unwrap_or(u32::MAX) as i32,
            hostname,
            path: wide(&raw[path_at + 2..]),
            droids: [droid(8), droid(24), droid(40), droid(56)],
            mac_address: from_droid.as_ref().map(|(_, mac)| mac.clone()),
            created: from_droid.map(|(created, _)| created),
        });
        at += size;
        if version != 1 {
            // Then the size of a property store, and the store.
            let Some(store) = u32_at(data, at) else { break };
            at += 4 + store as usize;
        }
    }
    out
}

fn automatic_list(data: &[u8]) -> Result<Vec<Row>, String> {
    let compound = cfb::open(data)?;
    let table = compound
        .streams
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("DestList"))
        .map(|(_, content)| dest_list(content))
        .unwrap_or_default();
    let mut rows = Vec::new();
    let mut used = vec![false; compound.streams.len()];
    for listed in table {
        let stream = compound.streams.iter().position(|(name, _)| {
            u32::from_str_radix(name, 16).is_ok_and(|number| number == listed.entry_number)
        });
        if let Some(index) = stream {
            used[index] = true;
        }
        rows.push(Row {
            entry: Some(format!("{:x}", listed.entry_number)),
            link: stream.map(|index| lnk::read(&compound.streams[index].1)),
            table: Some(listed),
            category: None,
        });
    }
    // Shortcuts the table does not mention: left behind when an entry was
    // removed from the list, and still evidence.
    for (index, (name, content)) in compound.streams.iter().enumerate() {
        // The table and its own properties are not shortcuts.
        if used[index]
            || name.eq_ignore_ascii_case("DestList")
            || name.eq_ignore_ascii_case("DestListPropertyStore")
        {
            continue;
        }
        rows.push(Row {
            entry: Some(name.to_ascii_lowercase()),
            link: Some(lnk::read(content)),
            ..Row::default()
        });
    }
    Ok(rows)
}

/// What ends each category of a custom list.
const FOOTER: [u8; 4] = [0xAB, 0xFB, 0xBF, 0xBA];

fn find(data: &[u8], what: &[u8], from: usize) -> Option<usize> {
    data.get(from..)?
        .windows(what.len())
        .position(|window| window == what)
        .map(|at| at + from)
}

fn custom_list(data: &[u8]) -> Result<Vec<Row>, String> {
    if data.len() <= 24 {
        // A program that has no list to show still leaves the file.
        return Ok(Vec::new());
    }
    if data[data.len() - 4..] != FOOTER {
        return Err("not a custom jump list: it does not end as one".to_string());
    }
    let mut rows = Vec::new();
    // A header of three numbers, then each category up to its footer.
    let mut start = 12;
    while let Some(end) = find(data, &FOOTER, start) {
        let category = match u32_at(data, start) {
            Some(0) => u16_at(data, start + 4)
                .and_then(|chars| data.get(start + 6..start + 6 + chars as usize * 2))
                .map(wide),
            Some(1) => Some(
                match u32_at(data, start + 4) {
                    Some(1) => "frequent",
                    Some(2) => "recent",
                    _ => "known",
                }
                .to_string(),
            ),
            Some(2) => Some("tasks".to_string()),
            _ => None,
        };
        // Each shortcut begins as every shortcut does, and runs to the next
        // or to the footer; before each but the first is its class's
        // identifier, which is not part of the one before.
        let mut starts = Vec::new();
        let mut at = start;
        while let Some(found) = find(&data[..end], &lnk::SIGNATURE, at) {
            starts.push(found);
            at = found + 1;
        }
        for (index, &from) in starts.iter().enumerate() {
            let to = match starts.get(index + 1) {
                Some(&next)
                    if next >= from + 16 && data[next - 16..next] == lnk::SIGNATURE[4..] =>
                {
                    next - 16
                }
                Some(&next) => next,
                None => end,
            };
            rows.push(Row {
                entry: Some(format!("0x{from:x}")),
                category: category.clone(),
                link: Some(lnk::read(&data[from..to])),
                table: None,
            });
        }
        start = end + FOOTER.len();
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lnk::build::{droid, shortcut, wide as wide_bytes, MARCH_MS, MARCH_TICKS};

    fn listed(version: u32, number: u32, pin: i32, path: &str) -> Vec<u8> {
        let mut raw = vec![0u8; if version == 1 { 112 } else { 128 }];
        raw[8..24].copy_from_slice(&[0xAA; 16]);
        raw[24..40].copy_from_slice(&droid());
        raw[72..82].copy_from_slice(b"laptop-ada");
        raw[88..92].copy_from_slice(&number.to_le_bytes());
        raw[96..100].copy_from_slice(&2.5f32.to_le_bytes());
        raw[100..108].copy_from_slice(&MARCH_TICKS.to_le_bytes());
        raw[108..112].copy_from_slice(&pin.to_le_bytes());
        if version != 1 {
            raw[116..120].copy_from_slice(&7u32.to_le_bytes());
        }
        raw.extend((path.encode_utf16().count() as u16).to_le_bytes());
        raw.extend(wide_bytes(path));
        if version != 1 {
            raw.extend(0u32.to_le_bytes());
        }
        raw
    }

    fn table(version: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = vec![0u8; 32];
        raw[0..4].copy_from_slice(&version.to_le_bytes());
        raw[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for entry in entries {
            raw.extend(entry);
        }
        raw
    }

    const AUTOMATIC: &str = "C:\\Users\\ada\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\5F7B5F1E01B83767.automaticDestinations-ms";

    #[test]
    fn an_automatic_list_joins_the_table_to_its_shortcuts() {
        let raw = cfb::build::file(&[
            ("1", shortcut()),
            (
                "DestList",
                table(
                    4,
                    &[
                        listed(4, 0x1b, -1, "C:\\Users\\ada\\gone.txt"),
                        listed(4, 1, 0, "C:\\Users\\ada\\notes.txt"),
                    ],
                ),
            ),
            ("a", shortcut()),
        ]);
        let entries = JumpLists
            .parse(&[SourceFile::from_bytes(AUTOMATIC, raw)])
            .unwrap();
        crate::assert_declared_fields("jumplist", JumpLists.fields(), &entries);
        assert_eq!(entries.len(), 3);

        // In the table, with no shortcut of its own.
        let gone = &entries[0];
        assert_eq!(gone["list"], "automatic");
        assert_eq!(gone["app_id"], "5f7b5f1e01b83767");
        assert_eq!(gone["username"], "ada");
        assert_eq!(gone["entry"], "1b");
        assert_eq!(gone["entry_number"], 27);
        assert_eq!(gone["mru_position"], 0);
        assert_eq!(gone["pinned"], false);
        assert_eq!(gone["pin_position"], Value::Null);
        assert_eq!(gone["entry_path"], "C:\\Users\\ada\\gone.txt");
        assert_eq!(gone["target_path"], Value::Null);

        let notes = &entries[1];
        assert_eq!(notes["entry"], "1");
        assert_eq!(notes["mru_position"], 1);
        assert_eq!(notes["destlist_version"], 4);
        assert_eq!(notes["last_used"], MARCH_MS);
        assert_eq!(notes["interaction_count"], 7);
        assert_eq!(notes["access_count"], 2.5);
        assert_eq!(notes["pinned"], true);
        assert_eq!(notes["pin_position"], 0);
        assert_eq!(notes["hostname"], "laptop-ada");
        assert_eq!(notes["entry_mac_address"], "00:11:22:33:44:55");
        assert_eq!(notes["entry_created"], MARCH_MS);
        assert_eq!(
            notes["entry_volume_droid"],
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        );
        assert_eq!(notes["entry_volume_droid_birth"], Value::Null);
        assert_eq!(notes["target_path"], "C:\\Users\\ada\\notes.txt");
        assert_eq!(notes["machine_id"], "workstation-7");
        assert_eq!(notes["error"], Value::Null);

        // A shortcut the table does not mention.
        let left = &entries[2];
        assert_eq!(left["entry"], "a");
        assert_eq!(left["entry_number"], Value::Null);
        assert_eq!(left["target_path"], "C:\\Users\\ada\\notes.txt");
    }

    #[test]
    fn the_first_version_of_the_table_is_read_by_its_count() {
        let mut raw = table(1, &[listed(1, 2, -1, "D:\\a.txt")]);
        raw.extend([0u8; 300]);
        let found = dest_list(&raw);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "D:\\a.txt");
        assert_eq!(found[0].interaction_count, None);
        assert_eq!(found[0].entry_number, 2);
    }

    fn custom() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend(2u32.to_le_bytes());
        raw.extend(2u32.to_le_bytes());
        raw.extend(0u32.to_le_bytes());
        // A category the program named, with two shortcuts.
        raw.extend(0u32.to_le_bytes());
        raw.extend(12u16.to_le_bytes());
        raw.extend(wide_bytes("Most visited"));
        raw.extend(2u32.to_le_bytes());
        for _ in 0..2 {
            raw.extend(&lnk::SIGNATURE[4..]);
            raw.extend(shortcut());
        }
        raw.extend(FOOTER);
        // The program's tasks, with one.
        raw.extend(2u32.to_le_bytes());
        raw.extend(1u32.to_le_bytes());
        raw.extend(&lnk::SIGNATURE[4..]);
        raw.extend(shortcut());
        raw.extend(FOOTER);
        raw
    }

    #[test]
    fn a_custom_list_gives_each_shortcut_under_its_category() {
        let path = "C:\\Users\\ada\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations\\28c8b86deab549a1.customDestinations-ms";
        let entries = JumpLists
            .parse(&[
                SourceFile::from_bytes(path, custom()),
                SourceFile::from_bytes(path, vec![0u8; 24]),
            ])
            .unwrap();
        crate::assert_declared_fields("jumplist", JumpLists.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["list"], "custom");
        assert_eq!(entries[0]["app_id"], "28c8b86deab549a1");
        assert_eq!(entries[0]["category"], "Most visited");
        assert_eq!(entries[1]["category"], "Most visited");
        assert_eq!(entries[2]["category"], "tasks");
        assert_ne!(entries[0]["entry"], entries[1]["entry"]);
        for entry in &entries {
            assert_eq!(entry["target_path"], "C:\\Users\\ada\\notes.txt");
            assert_eq!(entry["error"], Value::Null, "{entry}");
            assert_eq!(entry["entry_number"], Value::Null);
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_entry_that_says_so() {
        let entries = JumpLists
            .parse(&[
                SourceFile::from_bytes(AUTOMATIC, b"not a compound file at all".to_vec()),
                SourceFile::from_bytes("C:\\x\\1.customDestinations-ms", vec![1u8; 64]),
            ])
            .unwrap();
        crate::assert_declared_fields("jumplist", JumpLists.fields(), &entries);
        assert_eq!(entries.len(), 2);
        assert!(entries[0]["error"].is_string());
        assert!(entries[1]["error"].is_string());
        // Cut anywhere: never a panic.
        let whole = custom();
        for end in 0..whole.len() {
            let _ = custom_list(&whole[..end]);
        }
        let whole = table(4, &[listed(4, 1, 0, "C:\\a")]);
        for end in 0..whole.len() {
            dest_list(&whole[..end]);
        }
    }
}
