//! Folders each user opened in Explorer, from the "shellbags".
//!
//! Explorer remembers how each folder a user opened was laid out: its
//! window size, its view, its sort order. To do that it keeps a tree of
//! every folder the user has opened, in the user's own hives, and the tree
//! outlives the folders. A folder on a USB stick that was unplugged years
//! ago, a network share since taken down, a folder since deleted: if the
//! user opened it in Explorer, it is still in the tree.
//!
//! The tree is under `Software\Microsoft\Windows\Shell\BagMRU` in
//! `NTUSER.DAT` and under `Local Settings\Software\Microsoft\Windows\Shell\
//! BagMRU` in `UsrClass.dat`; most of it is in the second. Each key is a
//! folder. Its numbered values are the folders inside it that were opened,
//! each stored as one step (see `shellitem`), and its subkey of the same
//! number is that folder's own key.
//!
//! One entry for each folder in the tree:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   user, user_sid       whose hive it is
//!   key_path             the folder's own key, from the hive's root
//!   key_last_write       when that key was last written: as a rule, when
//!                        a folder inside this one was first opened, or
//!                        this one's place in the tree was made
//!   first_opened         the same time, for a folder with no folders
//!                        under it in the tree: nothing has written to
//!                        its key since it was made, so this is when the
//!                        folder was first opened
//!   bag_path             the parent's key, from `BagMRU` down: how other
//!                        tools name a place in the tree
//!   bag_last_write       when the parent's key was last written
//!   slot                 the folder's number among those in its parent
//!   mru_position         its place in the order its parent's folders were
//!                        last opened in: 0 is the most recent
//!   node_slot            the number of the folder's view settings, under
//!                        `Shell\Bags`
//!   has_view_settings    true if those settings are there: the folder was
//!                        not only passed through but shown
//!   path                 the folder, as a path
//!   name                 its own name
//!   kind, type           what kind of step it is, and its type number
//!   child_count          how many folders inside it are in the tree
//!   item_created, item_modified, item_accessed
//!                        the folder as the file system described it when
//!                        it was recorded, to two seconds
//!   mft_entry, mft_sequence
//!                        its record in the file table, and how many times
//!                        that record had been used
//!   last_used            the parent key's last write, for the folder at
//!                        position 0: when the most recently opened folder
//!                        in the parent was opened

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::hive_state;
use crate::explorer::{mru_order, user_hives, UserHive};
use crate::hive::Key;
use crate::shellitem::{self, Item};
use crate::{ParseError, Parser, SourceFile};

pub struct Shellbags;

/// Where the tree is, in either hive, with where its view settings are.
const TREES: [(&str, &str); 4] = [
    (
        r"Software\Microsoft\Windows\Shell\BagMRU",
        r"Software\Microsoft\Windows\Shell\Bags",
    ),
    (
        r"Software\Microsoft\Windows\ShellNoRoam\BagMRU",
        r"Software\Microsoft\Windows\ShellNoRoam\Bags",
    ),
    (
        r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
        r"Local Settings\Software\Microsoft\Windows\Shell\Bags",
    ),
    (
        r"Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
        r"Local Settings\Software\Microsoft\Windows\ShellNoRoam\Bags",
    ),
];

const FIELDS: [&str; 25] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "key_path",
    "key_last_write",
    "first_opened",
    "bag_path",
    "bag_last_write",
    "slot",
    "mru_position",
    "node_slot",
    "has_view_settings",
    "path",
    "name",
    "kind",
    "type",
    "child_count",
    "item_created",
    "item_modified",
    "item_accessed",
    "mft_entry",
    "mft_sequence",
    "last_used",
    "error",
];

/// How deep a tree is followed. Windows' own limit on a path is far less.
const DEPTH: usize = 128;

impl Parser for Shellbags {
    fn artifact_id(&self) -> &'static str {
        "shellbags"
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
            for (tree, settings) in TREES {
                let Some(root) = user.hive.open(tree).map_err(|e| user.malformed(e))? else {
                    continue;
                };
                let settings = user.hive.open(settings).map_err(|e| user.malformed(e))?;
                let mut walk = Walk {
                    user: &user,
                    settings,
                    entries: &mut entries,
                };
                walk.folder(&root, tree, &[], 0)?;
            }
        }
        Ok(entries)
    }
}

struct Walk<'a, 'h> {
    user: &'a UserHive<'a>,
    settings: Option<Key<'h>>,
    entries: &'a mut Vec<Value>,
}

impl Walk<'_, '_> {
    /// The folders inside one folder of the tree, and theirs in turn.
    fn folder(
        &mut self,
        key: &Key<'_>,
        key_path: &str,
        above: &[Item],
        depth: usize,
    ) -> Result<(), ParseError> {
        let user = self.user;
        let values = key.values().map_err(|e| user.malformed(e))?;
        let order = values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case("MRUListEx"))
            .map(|value| mru_order(&value.data))
            .unwrap_or_default();
        let written = key.last_write();
        for value in &values {
            let Ok(slot) = value.name.parse::<u32>() else {
                continue;
            };
            let item = shellitem::parse(&value.data);
            let mut steps = above.to_vec();
            steps.push(item.clone());
            let child_path = format!(r"{key_path}\{slot}");
            let child = key.subkey(&value.name).map_err(|e| user.malformed(e))?;
            let node_slot = child.as_ref().and_then(|child| {
                child
                    .values()
                    .ok()?
                    .into_iter()
                    .find(|value| value.name.eq_ignore_ascii_case("NodeSlot"))?
                    .number()
            });
            let shown = match (node_slot, &self.settings) {
                (Some(number), Some(settings)) => Some(
                    settings
                        .subkey(&number.to_string())
                        .map_err(|e| user.malformed(e))?
                        .is_some(),
                ),
                _ => None,
            };
            let position = order.iter().position(|listed| *listed == slot);
            self.entries.push(json!({
                "source": user.source.original_path,
                "hive_state": hive_state(&user.hive),
                "user": user.place.user,
                "user_sid": user.sid,
                "key_path": child_path,
                "key_last_write": child.as_ref().map(Key::last_write),
                // A folder with nothing under it in the tree has had its key
                // written once: when it was made.
                "first_opened": child
                    .as_ref()
                    .filter(|child| child.subkey_count() == 0)
                    .map(Key::last_write),
                "bag_path": key_path.rfind("BagMRU").map(|at| &key_path[at..]),
                "bag_last_write": written,
                "slot": slot,
                "mru_position": position,
                "node_slot": node_slot,
                "has_view_settings": shown,
                "path": shellitem::path(&steps),
                "name": item.name,
                "kind": item.kind,
                "type": format!("0x{:02x}", item.type_byte),
                "child_count": child.as_ref().map(Key::subkey_count),
                "item_created": item.created,
                "item_modified": item.modified,
                "item_accessed": item.accessed,
                "mft_entry": item.mft_entry,
                "mft_sequence": item.mft_sequence,
                "last_used": (position == Some(0)).then_some(written),
                "error": (child.is_some() && depth >= DEPTH)
                    .then_some("the tree goes deeper than is followed"),
            }));
            if let Some(child) = child.filter(|_| depth < DEPTH) {
                self.folder(&child, &child_path, &steps, depth + 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};
    use crate::shellitem::build::{drive, entry, this_pc, FAT_MARCH_MS};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn order(numbers: &[u32]) -> Data<'static> {
        let mut data = Vec::new();
        for number in numbers.iter().chain([&u32::MAX]) {
            data.extend(number.to_le_bytes());
        }
        Data::Raw(3, data)
    }

    #[test]
    fn the_tree_of_opened_folders_is_read_with_each_folders_path() {
        let mut b = Builder::new();
        // This PC > E: > exfil and E: > staging; exfil was opened last.
        let slot = [b.value("NodeSlot", Data::Dword(9))];
        let exfil = b.key("0", MARCH + 20_000_000, &slot, &[]);
        let slot = [b.value("NodeSlot", Data::Dword(10))];
        let staging = b.key("1", MARCH, &slot, &[]);
        let in_e = [
            b.value(
                "0",
                Data::Raw(3, entry(true, "EXFIL", "exfil", 0, 40 | 2 << 48)),
            ),
            b.value("1", Data::Raw(3, entry(true, "STAGING", "staging", 0, 41))),
            b.value("MRUListEx", order(&[0, 1])),
            b.value("NodeSlot", Data::Dword(8)),
        ];
        let e = b.key("0", MARCH + 10_000_000, &in_e, &[exfil, staging]);
        let in_pc = [
            b.value("0", Data::Raw(3, drive('E'))),
            b.value("MRUListEx", order(&[0])),
        ];
        let pc = b.key("0", MARCH, &in_pc, &[e]);
        let in_root = [
            b.value("0", Data::Raw(3, this_pc())),
            b.value("MRUListEx", order(&[0])),
        ];
        let tree = b.key("BagMRU", MARCH, &in_root, &[pc]);
        let nine = b.key("9", 0, &[], &[]);
        let bags = b.key("Bags", 0, &[], &[nine]);
        let shell = b.key("Shell", 0, &[], &[tree, bags]);
        let top = TREES[2]
            .0
            .rsplit('\\')
            .skip(2)
            .fold(shell, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[top]);
        let source = SourceFile::from_bytes(
            r"C:\Users\analyst\AppData\Local\Microsoft\Windows\UsrClass.dat",
            b.finish(root, 1, 1),
        );

        let entries = Shellbags.parse(&[source]).unwrap();
        crate::assert_declared_fields("shellbags", &FIELDS, &entries);
        let paths: Vec<_> = entries
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["This PC", "E:", r"E:\exfil", r"E:\staging"]);
        let exfil = &entries[2];
        assert_eq!(exfil["user"], "analyst");
        assert_eq!(exfil["name"], "exfil");
        assert_eq!(exfil["kind"], "folder");
        assert_eq!(exfil["type"], "0x31");
        assert_eq!(
            exfil["key_path"],
            r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU\0\0\0"
        );
        assert_eq!(exfil["key_last_write"], MARCH_MS + 2000);
        assert_eq!(exfil["bag_path"], r"BagMRU\0\0");
        assert_eq!(exfil["first_opened"], MARCH_MS + 2000);
        assert_eq!(exfil["bag_last_write"], MARCH_MS + 1000);
        assert_eq!(
            entries[1]["first_opened"],
            Value::Null,
            "it has folders under it"
        );
        assert_eq!(
            (&exfil["slot"], &exfil["mru_position"]),
            (&json!(0), &json!(0))
        );
        assert_eq!(exfil["node_slot"], 9);
        assert_eq!(exfil["has_view_settings"], true);
        assert_eq!(exfil["item_modified"], FAT_MARCH_MS);
        assert_eq!(exfil["mft_entry"], 40);
        assert_eq!(exfil["mft_sequence"], 2);
        assert_eq!(exfil["child_count"], 0);
        // The parent's last write is when the folder at position 0 was
        // opened, and says nothing of the others.
        assert_eq!(exfil["last_used"], MARCH_MS + 1000);
        let staging = &entries[3];
        assert_eq!(staging["mru_position"], 1);
        assert_eq!(staging["last_used"], Value::Null);
        assert_eq!(staging["has_view_settings"], false);
        assert_eq!(entries[1]["child_count"], 2);
    }
}
