//! What each user lately ran, opened and saved, from the "most recently
//! used" lists Explorer keeps in the user's hive.
//!
//! Six lists, each kept for the user's convenience and each a record of
//! something done by hand:
//!
//!   run           what was typed into the Run box (Win+R)
//!   recent_docs   files and folders opened through Explorer, as its
//!                 "Recent" list has them: all together, and again under
//!                 each file extension
//!   open_save     files chosen in an Open or Save dialog, by extension.
//!                 Each is stored as the steps to it (see `shellitem`), so
//!                 the entry carries the file's times and its record in
//!                 the file table as they were then
//!   last_visited  for each program that showed an Open or Save dialog,
//!                 the folder it was last used in
//!   dialog_size   each program that showed an Open or Save dialog, from
//!                 where Explorer keeps the size the dialog was left at
//!                 (`CIDSizeMRU`). A program is here from the first time
//!                 it showed one, whatever was or was not chosen in it
//!   first_folder  each program that showed an Open or Save dialog, with
//!                 the folder the dialog first opened in for it
//!                 (`FirstFolder`)
//!
//! Each list is a key of numbered (or lettered) values with a value beside
//! them giving the order they were last used in.
//!
//! Fields:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   user, user_sid       whose hive it is
//!   list                 which of the six
//!   key_path             the key, from the hive's root
//!   key_last_write       when the key was last written
//!   value_name           the value, as stored
//!   mru_position         the entry's place in the order, as the registry
//!                        counts it: 0 is the most recent. Empty for an
//!                        entry the order does not name
//!   extension            for recent_docs and open_save, the extension the
//!                        key is for; `*` is every kind, `Folder` folders
//!   name                 the command typed (run), the file or folder
//!                        (recent_docs, open_save), or the program
//!                        (last_visited, dialog_size)
//!   path                 the full path, where the entry stores the steps
//!                        to it (open_save, last_visited)
//!   shortcut             for recent_docs, the shortcut in the user's
//!                        Recent folder that goes with the entry
//!   item_created, item_modified, item_accessed, item_size
//!                        the file or folder as the file system described
//!                        it when the entry was made, to two seconds
//!   mft_entry, mft_sequence
//!                        its record in the file table, and how many times
//!                        that record had been used
//!   last_used            the key's last write, for the most recent entry
//!                        only: the one time that can be tied to an entry

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::hive_state;
use crate::explorer::{mru_order, user_hives, UserHive};
use crate::hive::{self, Key};
use crate::shellitem::{self, Item};
use crate::{ParseError, Parser, SourceFile};

pub struct MruLists;

const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";

const FIELDS: [&str; 20] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "list",
    "key_path",
    "key_last_write",
    "value_name",
    "mru_position",
    "extension",
    "name",
    "path",
    "shortcut",
    "item_created",
    "item_modified",
    "item_accessed",
    "item_size",
    "mft_entry",
    "mft_sequence",
    "last_used",
];

impl Parser for MruLists {
    fn artifact_id(&self) -> &'static str {
        "mru_lists"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let open = |path: &str| user.hive.open(path).map_err(|e| user.malformed(e));
            let subkeys = |key: &Key<'_>| -> Result<Vec<String>, ParseError> {
                Ok(key
                    .subkeys()
                    .map_err(|e| user.malformed(e))?
                    .iter()
                    .map(Key::name)
                    .collect())
            };

            let path = format!(r"{EXPLORER}\RunMRU");
            if let Some(key) = open(&path)? {
                list(&user, &key, &path, "run", None, &mut entries)?;
            }
            let path = format!(r"{EXPLORER}\RecentDocs");
            if let Some(key) = open(&path)? {
                list(&user, &key, &path, "recent_docs", None, &mut entries)?;
                for extension in subkeys(&key)? {
                    let path = format!(r"{path}\{extension}");
                    if let Some(key) = open(&path)? {
                        list(
                            &user,
                            &key,
                            &path,
                            "recent_docs",
                            Some(&extension),
                            &mut entries,
                        )?;
                    }
                }
            }
            let path = format!(r"{EXPLORER}\ComDlg32\OpenSavePidlMRU");
            if let Some(key) = open(&path)? {
                for extension in subkeys(&key)? {
                    let path = format!(r"{path}\{extension}");
                    if let Some(key) = open(&path)? {
                        list(
                            &user,
                            &key,
                            &path,
                            "open_save",
                            Some(&extension),
                            &mut entries,
                        )?;
                    }
                }
            }
            let path = format!(r"{EXPLORER}\ComDlg32\LastVisitedPidlMRU");
            if let Some(key) = open(&path)? {
                list(&user, &key, &path, "last_visited", None, &mut entries)?;
            }
            let path = format!(r"{EXPLORER}\ComDlg32\CIDSizeMRU");
            if let Some(key) = open(&path)? {
                list(&user, &key, &path, "dialog_size", None, &mut entries)?;
            }
            let path = format!(r"{EXPLORER}\ComDlg32\FirstFolder");
            if let Some(key) = open(&path)? {
                list(&user, &key, &path, "first_folder", None, &mut entries)?;
            }
        }
        Ok(entries)
    }
}

/// What one value of a list says.
#[derive(Default)]
struct Read {
    name: Option<String>,
    path: Option<String>,
    shortcut: Option<String>,
    /// The file or folder the entry is about, where it is stored as an item.
    item: Option<Item>,
}

/// Text in two bytes to a character up to its terminator, and what follows.
fn wide_text(data: &[u8]) -> (String, &[u8]) {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    let used = ((units.len() + 1) * 2).min(data.len());
    (String::from_utf16_lossy(&units), &data[used..])
}

fn read(kind: &str, value: &hive::Value) -> Read {
    match kind {
        // "cmd\1": the command, and a marker Explorer adds.
        "run" => Read {
            name: value
                .string()
                .map(|text| text.strip_suffix(r"\1").unwrap_or(&text).to_string()),
            ..Read::default()
        },
        // The name, then an item for the shortcut made in the Recent folder.
        "recent_docs" => {
            let (name, rest) = wide_text(&value.data);
            let shortcut = (rest.len() > 4).then(|| shellitem::parse(rest).name);
            Read {
                name: Some(name),
                shortcut: shortcut.filter(|name| !name.starts_with('(')),
                ..Read::default()
            }
        }
        // The steps to the file.
        "open_save" => {
            let (items, _) = shellitem::parse_list(&value.data);
            Read {
                name: items.last().map(|item| item.name.clone()),
                path: (!items.is_empty()).then(|| shellitem::path(&items)),
                item: items.last().cloned(),
                ..Read::default()
            }
        }
        // The program, then the size and place of its dialog.
        "dialog_size" => Read {
            name: Some(wide_text(&value.data).0),
            ..Read::default()
        },
        // The program, then the folder, both as text.
        "first_folder" => {
            let (name, rest) = wide_text(&value.data);
            let (folder, _) = wide_text(rest);
            Read {
                name: Some(name),
                path: (!folder.is_empty()).then_some(folder),
                ..Read::default()
            }
        }
        // The program, then the steps to the folder.
        _ => {
            let (name, rest) = wide_text(&value.data);
            let (items, _) = shellitem::parse_list(rest);
            Read {
                name: Some(name),
                path: (!items.is_empty()).then(|| shellitem::path(&items)),
                item: items.last().cloned(),
                ..Read::default()
            }
        }
    }
}

/// The entries of one list.
fn list(
    user: &UserHive<'_>,
    key: &Key<'_>,
    key_path: &str,
    kind: &'static str,
    extension: Option<&str>,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let written = key.last_write();
    let values = key.values().map_err(|e| user.malformed(e))?;
    let is_order =
        |name: &str| name.eq_ignore_ascii_case("MRUListEx") || name.eq_ignore_ascii_case("MRUList");
    // The order, as value names: numbers in MRUListEx, letters in MRUList.
    let order: Vec<String> = values
        .iter()
        .find(|value| is_order(&value.name))
        .map(|value| {
            if value.name.eq_ignore_ascii_case("MRUListEx") {
                mru_order(&value.data).iter().map(u32::to_string).collect()
            } else {
                value
                    .string()
                    .unwrap_or_default()
                    .chars()
                    .map(String::from)
                    .collect()
            }
        })
        .unwrap_or_default();
    let mut found: Vec<(Option<usize>, &hive::Value)> = values
        .iter()
        .filter(|value| !is_order(&value.name) && !value.name.is_empty())
        .map(|value| (order.iter().position(|name| *name == value.name), value))
        .collect();
    found.sort_by_key(|(position, _)| position.unwrap_or(usize::MAX));
    for (position, value) in found {
        let read = read(kind, value);
        let item = read.item.as_ref();
        entries.push(json!({
            "source": user.source.original_path,
            "hive_state": hive_state(&user.hive),
            "user": user.place.user,
            "user_sid": user.sid,
            "list": kind,
            "key_path": key_path,
            "key_last_write": written,
            "value_name": value.name,
            "mru_position": position,
            "extension": extension,
            "name": read.name,
            "path": read.path,
            "shortcut": read.shortcut,
            "item_created": item.and_then(|item| item.created),
            "item_modified": item.and_then(|item| item.modified),
            "item_accessed": item.and_then(|item| item.accessed),
            "item_size": item.and_then(|item| item.size),
            "mft_entry": item.and_then(|item| item.mft_entry),
            "mft_sequence": item.and_then(|item| item.mft_sequence),
            "last_used": (position == Some(0)).then_some(written),
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};
    use crate::shellitem::build::{drive, entry, list as id_list, this_pc, FAT_MARCH_MS};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn wide(text: &str) -> Vec<u8> {
        let mut text = text.to_string();
        text.push('\0');
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn order(numbers: &[u32]) -> Data<'static> {
        let mut data = Vec::new();
        for number in numbers.iter().chain([&u32::MAX]) {
            data.extend(number.to_le_bytes());
        }
        Data::Raw(3, data)
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let run = [
            b.value("a", Data::Text(r"cmd\1")),
            b.value("b", Data::Text(r"\\fileserver\c$\1")),
            b.value("MRUList", Data::Text("ba")),
        ];
        let run = b.key("RunMRU", MARCH, &run, &[]);

        let mut doc = wide("Budget 2024.xlsx");
        doc.extend(entry(false, "BUDGET~1.LNK", "Budget 2024.lnk", 0, 0));
        let docs = [
            b.value("0", Data::Raw(3, doc.clone())),
            b.value("MRUListEx", order(&[0])),
        ];
        let by_type = [
            b.value("0", Data::Raw(3, doc)),
            b.value("MRUListEx", order(&[0])),
        ];
        let xlsx = b.key(".xlsx", MARCH, &by_type, &[]);
        let docs = b.key("RecentDocs", MARCH, &docs, &[xlsx]);

        let saved = id_list(&[
            this_pc(),
            drive('E'),
            entry(true, "EXFIL", "exfil", 0, 40 | 1 << 48),
            entry(false, "ARCHIVE.7Z", "archive.7z", 5_000_000, 41 | 3 << 48),
        ]);
        let saved = [
            b.value("0", Data::Raw(3, saved)),
            b.value("MRUListEx", order(&[0])),
        ];
        let seven = b.key("7z", MARCH, &saved, &[]);
        let open_save = b.key("OpenSavePidlMRU", 0, &[], &[seven]);
        let mut visited = wide("7zFM.exe");
        visited.extend(id_list(&[
            this_pc(),
            drive('E'),
            entry(true, "EXFIL", "exfil", 0, 40),
        ]));
        let visited = [
            b.value("0", Data::Raw(3, visited)),
            b.value("MRUListEx", order(&[0])),
        ];
        let visited = b.key("LastVisitedPidlMRU", MARCH, &visited, &[]);
        let mut sized = wide("7zFM.exe");
        sized.resize(0x208, 0);
        sized.extend([0x20, 3, 0, 0, 0x58, 2, 0, 0]);
        let sized = [
            b.value("0", Data::Raw(3, sized)),
            b.value("MRUListEx", order(&[0])),
        ];
        let sized = b.key("CIDSizeMRU", MARCH, &sized, &[]);
        let mut first = wide("notepad.exe");
        first.extend(wide(r"C:\Users\analyst\Documents"));
        let mut second = wide("7zFM.exe");
        second.extend(wide(r"E:\exfil"));
        let first = [
            b.value("0", Data::Raw(3, first)),
            b.value("1", Data::Raw(3, second)),
            b.value("MRUListEx", order(&[1, 0])),
        ];
        let first = b.key("FirstFolder", MARCH, &first, &[]);
        let dialogs = b.key("ComDlg32", 0, &[], &[open_save, visited, sized, first]);

        let explorer = b.key("Explorer", 0, &[], &[run, docs, dialogs]);
        let software = EXPLORER
            .rsplit('\\')
            .skip(1)
            .fold(explorer, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn each_list_is_read_in_the_order_it_was_used() {
        let entries = MruLists.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("mru_lists", &FIELDS, &entries);
        let of =
            |list: &str| -> Vec<&Value> { entries.iter().filter(|e| e["list"] == list).collect() };

        let run = of("run");
        assert_eq!(run.len(), 2);
        assert_eq!(run[0]["name"], r"\\fileserver\c$");
        assert_eq!(
            (&run[0]["value_name"], &run[0]["mru_position"]),
            (&json!("b"), &json!(0))
        );
        assert_eq!(run[0]["last_used"], MARCH_MS);
        assert_eq!(run[1]["name"], "cmd");
        assert_eq!(run[1]["last_used"], Value::Null);

        let docs = of("recent_docs");
        assert_eq!(
            docs.len(),
            2,
            "once in the whole list and once under its extension"
        );
        assert_eq!(docs[0]["name"], "Budget 2024.xlsx");
        assert_eq!(docs[0]["shortcut"], "Budget 2024.lnk");
        assert_eq!(docs[0]["extension"], Value::Null);
        assert_eq!(docs[1]["extension"], ".xlsx");
        assert!(docs[1]["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"RecentDocs\.xlsx"));

        let saved = of("open_save");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0]["path"], r"E:\exfil\archive.7z");
        assert_eq!(saved[0]["name"], "archive.7z");
        assert_eq!(saved[0]["extension"], "7z");
        assert_eq!(saved[0]["item_size"], 5_000_000);
        assert_eq!(saved[0]["item_modified"], FAT_MARCH_MS);
        assert_eq!(saved[0]["mft_entry"], 41);
        assert_eq!(saved[0]["mft_sequence"], 3);

        let visited = of("last_visited");
        assert_eq!(visited[0]["name"], "7zFM.exe");
        assert_eq!(visited[0]["path"], r"E:\exfil");
        assert_eq!(visited[0]["user"], "analyst");

        // The program is all that is taken from where its dialog's size
        // is kept.
        let sized = of("dialog_size");
        assert_eq!(sized.len(), 1);
        assert_eq!(sized[0]["name"], "7zFM.exe");
        assert_eq!(sized[0]["path"], Value::Null);
        assert_eq!(sized[0]["last_used"], MARCH_MS);

        // The program and the folder its dialog first showed, most recent
        // first.
        let first = of("first_folder");
        assert_eq!(first.len(), 2);
        assert_eq!(first[0]["name"], "7zFM.exe");
        assert_eq!(first[0]["path"], r"E:\exfil");
        assert_eq!(first[0]["mru_position"], 0);
        assert_eq!(first[0]["last_used"], MARCH_MS);
        assert_eq!(first[1]["name"], "notepad.exe");
        assert_eq!(first[1]["path"], r"C:\Users\analyst\Documents");
        assert_eq!(first[1]["last_used"], Value::Null);
    }
}
