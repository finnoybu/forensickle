//! Recent items: the lists macOS keeps of what was opened lately and of
//! what a person pinned in the Finder.
//!
//! Each list is a file in `~/Library/Application Support/
//! com.apple.sharedfilelist`, named for what it lists:
//! `RecentDocuments`, `RecentApplications`, `RecentServers`,
//! `RecentHosts`, the Finder's `FavoriteItems`, `FavoriteVolumes` and
//! `ProjectsItems` (its tags), and under `ApplicationRecentDocuments` one
//! for each application, of the documents it opened. The ending says the
//! version of the list (`.sfl2`, `.sfl3`, `.sfl4`); all are keyed
//! archives of the same shape, a list of items and the list's settings.
//!
//! An item does not give a path. It gives a bookmark: what macOS needs to
//! find the file again if it is moved or its volume is mounted elsewhere.
//! A bookmark is the letters `book`, a header, and values found through a
//! table of numbered keys: the folders of the path, the volume's name,
//! identifier and when it was made, when the file was made, and who made
//! the bookmark. A file since deleted is still named here, and so is a
//! volume no longer attached.
//!
//! One entry for each item. Entry fields:
//!   source, username   the list's file, and whose it is
//!   file_modified      when the list was last written, UTC epoch ms
//!   list               which list, from the file's name
//!   list_app           for an application's own list, its identifier
//!   list_limit         how many items the list is set to keep
//!   position           the item's place in the list, from 0. macOS puts
//!                      the newest first in the lists of recent things
//!   item_id            the list's identifier for the item
//!   name               the item's name, as the list has it
//!   path               the file or folder, from the bookmark
//!   url                the address, for what is not a file: a server, a
//!                      Finder tag, one of the Finder's own places
//!   display_name       the name the Finder showed for it
//!   target_created     when the file or folder was made
//!   inode              its number on its volume
//!   volume_name, volume_path, volume_uuid, volume_url
//!   volume_created, volume_size
//!   volume_is_boot     whether it was the volume the Mac started from
//!   bookmark_user, bookmark_uid
//!                      the account the bookmark was made by
//!   hidden, pinned     as the list marks the item
//!   last_seen          when the Finder last saw a volume or server
//!   special_item       the Finder's name for one of its own places
//!   on_disk_...        what is at `path` now, looked up on the endpoint
//!   error              why a list or an item could not be read
//!
//! The lists keep no time for an item: the order is the only record of
//! what was opened after what.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::plist::{mac_time, Plist};
use crate::psreadline::username_from_path;
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct RecentItems;

const OWN: [&str; 26] = [
    "source",
    "username",
    "file_modified",
    "list",
    "list_app",
    "list_limit",
    "position",
    "item_id",
    "name",
    "path",
    "url",
    "display_name",
    "target_created",
    "inode",
    "volume_name",
    "volume_path",
    "volume_uuid",
    "volume_url",
    "volume_created",
    "volume_size",
    "volume_is_boot",
    "bookmark_user",
    "bookmark_uid",
    "hidden",
    "pinned",
    "last_seen",
];
const MORE: [&str; 2] = ["special_item", "error"];
const COUNT: usize = OWN.len() + MORE.len() + crate::ON_DISK_FIELDS.len();

const FIELDS: [&str; COUNT] = {
    let mut fields = [""; COUNT];
    let mut at = 0;
    while at < OWN.len() {
        fields[at] = OWN[at];
        at += 1;
    }
    let mut index = 0;
    while index < MORE.len() {
        fields[at] = MORE[index];
        at += 1;
        index += 1;
    }
    index = 0;
    while index < crate::ON_DISK_FIELDS.len() {
        fields[at] = crate::ON_DISK_FIELDS[index];
        at += 1;
        index += 1;
    }
    fields
};

// --------------------------------------------------------------- bookmark

/// One value of a bookmark.
#[derive(Debug, Clone, PartialEq)]
enum Item {
    Text(String),
    Number(i64),
    Real(f64),
    Date(Option<i64>),
    Flag(bool),
    List(Vec<Item>),
    Other,
}

impl Item {
    fn text(&self) -> Option<&str> {
        match self {
            Item::Text(text) => Some(text),
            _ => None,
        }
    }
    fn number(&self) -> Option<i64> {
        match self {
            Item::Number(number) => Some(*number),
            _ => None,
        }
    }
    fn date(&self) -> Option<i64> {
        match self {
            Item::Date(time) => *time,
            _ => None,
        }
    }
    fn flag(&self) -> Option<bool> {
        match self {
            Item::Flag(flag) => Some(*flag),
            _ => None,
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?) as usize)
}

/// The value at a place in a bookmark's data: its length, its kind, and
/// its bytes.
fn item(data: &[u8], at: usize, depth: usize) -> Option<Item> {
    let length = u32_at(data, at)?;
    let kind = u32_at(data, at.checked_add(4)?)?;
    let start = at.checked_add(8)?;
    let bytes = data.get(start..start.checked_add(length)?)?;
    Some(match kind {
        // Text, and an address, which is text.
        0x0101 | 0x0901 => Item::Text(String::from_utf8_lossy(bytes).into_owned()),
        0x0303 => Item::Number(i64::from(i32::from_le_bytes(bytes.try_into().ok()?))),
        0x0304 => Item::Number(i64::from_le_bytes(bytes.try_into().ok()?)),
        0x0306 => Item::Real(f64::from_le_bytes(bytes.try_into().ok()?)),
        // The one value written the other way round.
        0x0400 => Item::Date(mac_time(f64::from_be_bytes(bytes.try_into().ok()?))),
        0x0500 => Item::Flag(false),
        0x0501 => Item::Flag(true),
        // A list is the places of its members. Nothing macOS writes is
        // nested deeper than a list of lists.
        0x0601 if depth < 4 => Item::List(
            bytes
                .chunks_exact(4)
                .map(|place| {
                    let place = u32::from_le_bytes([place[0], place[1], place[2], place[3]]);
                    item(data, place as usize, depth + 1).unwrap_or(Item::Other)
                })
                .collect(),
        ),
        _ => Item::Other,
    })
}

/// What a bookmark says of the file it is for.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Bookmark {
    pub(crate) path: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) display_name: Option<String>,
    pub(crate) created: Option<i64>,
    pub(crate) inode: Option<i64>,
    pub(crate) volume_name: Option<String>,
    pub(crate) volume_path: Option<String>,
    pub(crate) volume_uuid: Option<String>,
    pub(crate) volume_url: Option<String>,
    pub(crate) volume_created: Option<i64>,
    pub(crate) volume_size: Option<i64>,
    pub(crate) volume_is_boot: Option<bool>,
    pub(crate) user: Option<String>,
    pub(crate) uid: Option<i64>,
}

/// Reads a bookmark. Its first table is of the file itself; the tables
/// after it are of what the file is inside, and are not read.
pub(crate) fn bookmark(bytes: &[u8]) -> Result<Bookmark, String> {
    if !bytes.starts_with(b"book") {
        return Err("not a bookmark".into());
    }
    let cut = || "the bookmark is cut short".to_string();
    let start = u32_at(bytes, 12).ok_or_else(cut)?;
    let data = bytes.get(start..).ok_or_else(cut)?;
    let table = u32_at(data, 0).ok_or_else(cut)?;
    let count = u32_at(data, table.checked_add(16).ok_or_else(cut)?).ok_or_else(cut)?;
    // More keys than the data could hold is damage.
    if count > data.len() / 12 {
        return Err("the bookmark's table is longer than the bookmark".into());
    }
    let mut out = Bookmark::default();
    let mut folders: Option<Vec<String>> = None;
    for index in 0..count {
        let entry = table + 20 + index * 12;
        let (Some(key), Some(place)) = (u32_at(data, entry), u32_at(data, entry + 4)) else {
            return Err(cut());
        };
        let Some(value) = item(data, place, 0) else {
            continue;
        };
        let text = || value.text().map(str::to_string);
        match key {
            0x1003 => out.url = text(),
            0x1004 => {
                if let Item::List(parts) = &value {
                    folders = Some(
                        parts
                            .iter()
                            .filter_map(|part| part.text().map(str::to_string))
                            .collect(),
                    );
                }
            }
            0x1005 => {
                if let Item::List(numbers) = &value {
                    out.inode = numbers.last().and_then(Item::number);
                }
            }
            0x1040 => out.created = value.date(),
            0x2002 => out.volume_path = text(),
            0x2005 => out.volume_url = text(),
            0x2010 => out.volume_name = text(),
            0x2011 => out.volume_uuid = text(),
            0x2012 => out.volume_size = value.number(),
            0x2013 => out.volume_created = value.date(),
            0x2030 => out.volume_is_boot = value.flag(),
            0xc011 => out.user = text(),
            0xc012 => out.uid = value.number(),
            0xf017 => out.display_name = text(),
            _ => {}
        }
    }
    // The folders are counted from the top of the disk, whichever volume
    // the file is on.
    if let Some(folders) = folders.filter(|folders| !folders.is_empty()) {
        out.path = Some(format!("/{}", folders.join("/")));
    }
    Ok(out)
}

// ------------------------------------------------------------------ lists

/// A keyed archive made plain: every value that names another by number
/// is that other, and Apple's dictionaries and arrays are ours.
fn plain(objects: &[Plist], value: &Plist, depth: usize) -> Plist {
    if depth > 16 {
        return Plist::Null;
    }
    let value = match value {
        Plist::Uid(number) => match objects.get(*number as usize) {
            Some(other) => other,
            None => return Plist::Null,
        },
        other => other,
    };
    if value.text() == Some("$null") {
        return Plist::Null;
    }
    let members = |name: &str| value.get(name).map(Plist::list).unwrap_or_default();
    if value.get("NS.keys").is_some() {
        return Plist::Dict(
            members("NS.keys")
                .iter()
                .zip(members("NS.objects"))
                .filter_map(|(key, member)| {
                    let key = plain(objects, key, depth + 1);
                    Some((key.text()?.to_string(), plain(objects, member, depth + 1)))
                })
                .collect(),
        );
    }
    if value.get("NS.objects").is_some() {
        return Plist::List(
            members("NS.objects")
                .iter()
                .map(|member| plain(objects, member, depth + 1))
                .collect(),
        );
    }
    if let Some(Plist::Real(seconds)) = value.get("NS.time") {
        return Plist::Date(mac_time(*seconds));
    }
    if let Some(Plist::Data(bytes)) = value.get("NS.data") {
        return Plist::Data(bytes.clone());
    }
    if let Some(text) = value.get("NS.string") {
        return text.clone();
    }
    value.clone()
}

/// Which list a file is, and for an application's own list, which
/// application.
fn list_of(path: &str) -> (String, Option<String>) {
    let mut parts = path.rsplit(['\\', '/']);
    let file = parts.next().unwrap_or_default();
    let folder = parts.next().unwrap_or_default();
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let short = |name: &str| {
        name.strip_prefix("com.apple.LSSharedFileList.")
            .unwrap_or(name)
            .to_string()
    };
    if folder.ends_with(".ApplicationRecentDocuments") {
        (short(folder), Some(stem.to_string()))
    } else {
        (short(stem), None)
    }
}

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    blank_on_disk(&mut entry);
    let (list, app) = list_of(&source.original_path);
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("list".into(), json!(list));
    entry.insert("list_app".into(), json!(app));
    entry
}

fn list(source: &SourceFile, bytes: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let archive = crate::plist::read(bytes)?;
    let objects = archive
        .get("$objects")
        .map(Plist::list)
        .ok_or("not a keyed archive")?;
    let root = archive
        .get("$top")
        .and_then(|top| top.get("root"))
        .ok_or("the archive has no root")?;
    let root = plain(objects, root, 0);
    let items = root.get("items").ok_or("the list has no items")?;
    let settings = root.get("properties");
    let setting = |name: &str| settings.and_then(|all| all.get(name));
    let limit = setting("com.apple.LSSharedFileList.MaxAmount").and_then(Plist::integer);
    let app = setting("com.apple.LSSharedFileList.AppIdentifier").and_then(Plist::text);
    for (position, item) in items.list().iter().enumerate() {
        let mut entry = begin(source);
        if let Some(app) = app {
            entry.insert("list_app".into(), json!(app));
        }
        entry.insert("list_limit".into(), json!(limit));
        entry.insert("position".into(), json!(position));
        let either = |new: &str, old: &str| item.get(new).or_else(|| item.get(old));
        entry.insert(
            "item_id".into(),
            json!(either("uuid", "uniqueIdentifier").and_then(Plist::text)),
        );
        entry.insert(
            "name".into(),
            json!(either("Name", "name").and_then(Plist::text)),
        );
        let custom = item.get("CustomItemProperties");
        let own = |name: &str| custom.and_then(|all| all.get(name));
        let hidden = own("com.apple.LSSharedFileList.ItemIsHidden").and_then(Plist::boolean);
        let unseen = item
            .get("visibility")
            .and_then(Plist::integer)
            .map(|v| v != 0);
        entry.insert("hidden".into(), json!(hidden.or(unseen)));
        entry.insert(
            "pinned".into(),
            json!(own("kLSSharedTagFileListItemPinned").and_then(Plist::boolean)),
        );
        entry.insert(
            "last_seen".into(),
            json!(own("com.apple.LSSharedFileList.DateLastSeen").and_then(Plist::time)),
        );
        entry.insert(
            "special_item".into(),
            json!(own("com.apple.LSSharedFileList.SpecialItemIdentifier").and_then(Plist::text)),
        );
        match either("Bookmark", "bookmark") {
            Some(Plist::Data(data)) => match bookmark(data) {
                Ok(read) => {
                    entry.insert("path".into(), json!(read.path));
                    entry.insert("url".into(), json!(read.url));
                    entry.insert("display_name".into(), json!(read.display_name));
                    entry.insert("target_created".into(), json!(read.created));
                    entry.insert("inode".into(), json!(read.inode));
                    entry.insert("volume_name".into(), json!(read.volume_name));
                    entry.insert("volume_path".into(), json!(read.volume_path));
                    entry.insert("volume_uuid".into(), json!(read.volume_uuid));
                    entry.insert("volume_url".into(), json!(read.volume_url));
                    entry.insert("volume_created".into(), json!(read.volume_created));
                    entry.insert("volume_size".into(), json!(read.volume_size));
                    entry.insert("volume_is_boot".into(), json!(read.volume_is_boot));
                    entry.insert("bookmark_user".into(), json!(read.user));
                    entry.insert("bookmark_uid".into(), json!(read.uid));
                }
                Err(why) => {
                    entry.insert("error".into(), json!(why));
                }
            },
            _ => {
                entry.insert("error".into(), json!("the item has no bookmark"));
            }
        }
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for RecentItems {
    fn artifact_id(&self) -> &'static str {
        "recent_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let before = entries.len();
            let bytes = bytes_of(source)?;
            if let Err(why) = list(source, &bytes, &mut entries) {
                entries.truncate(before);
                let mut entry = begin(source);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    /// A value of a bookmark, for a test.
    pub(crate) enum B<'a> {
        Text(&'a str),
        Url(&'a str),
        Int(i32),
        Long(i64),
        Date(f64),
        Flag(bool),
        Texts(&'a [&'a str]),
        Longs(&'a [i64]),
    }

    fn put(data: &mut Vec<u8>, kind: u32, bytes: &[u8]) -> u32 {
        let at = data.len() as u32;
        data.extend((bytes.len() as u32).to_le_bytes());
        data.extend(kind.to_le_bytes());
        data.extend(bytes);
        while data.len() % 4 != 0 {
            data.push(0);
        }
        at
    }

    fn places(data: &mut Vec<u8>, places: Vec<u32>) -> u32 {
        let bytes: Vec<u8> = places.iter().flat_map(|p| p.to_le_bytes()).collect();
        put(data, 0x0601, &bytes)
    }

    /// A bookmark of the keys and values given.
    pub(crate) fn bookmark(values: &[(u32, B<'_>)]) -> Vec<u8> {
        // The data begins with the place of its table.
        let mut data = vec![0u8; 4];
        let mut table = Vec::new();
        for (key, value) in values {
            let at = match value {
                B::Text(text) => put(&mut data, 0x0101, text.as_bytes()),
                B::Url(text) => put(&mut data, 0x0901, text.as_bytes()),
                B::Int(number) => put(&mut data, 0x0303, &number.to_le_bytes()),
                B::Long(number) => put(&mut data, 0x0304, &number.to_le_bytes()),
                B::Date(seconds) => put(&mut data, 0x0400, &seconds.to_be_bytes()),
                B::Flag(flag) => put(&mut data, if *flag { 0x0501 } else { 0x0500 }, &[]),
                B::Texts(texts) => {
                    let each = texts
                        .iter()
                        .map(|text| put(&mut data, 0x0101, text.as_bytes()))
                        .collect();
                    places(&mut data, each)
                }
                B::Longs(numbers) => {
                    let each = numbers
                        .iter()
                        .map(|number| put(&mut data, 0x0304, &number.to_le_bytes()))
                        .collect();
                    places(&mut data, each)
                }
            };
            table.push((*key, at));
        }
        let at = data.len() as u32;
        data[..4].copy_from_slice(&at.to_le_bytes());
        data.extend((20 + table.len() as u32 * 12 - 8).to_le_bytes());
        data.extend(0xffff_fffeu32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend((table.len() as u32).to_le_bytes());
        for (key, place) in table {
            data.extend(key.to_le_bytes());
            data.extend(place.to_le_bytes());
            data.extend(0u32.to_le_bytes());
        }
        let mut out = b"book".to_vec();
        out.extend((64 + data.len() as u32).to_le_bytes());
        out.extend(0x1005_0000u32.to_le_bytes());
        out.extend(64u32.to_le_bytes());
        out.resize(64, 0);
        out.extend(data);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::{bookmark as made, B};
    use super::*;
    use crate::assert_declared_fields;
    use crate::plist::build::{binary, dict, text};

    const MARCH_MS: i64 = 1_709_251_200_000;
    const MARCH_2001: f64 = 730_944_000.0;
    const FOLDER: &str = "/Users/ada/Library/Application Support/com.apple.sharedfilelist";

    /// A keyed archive of a list: its items and its settings.
    fn archive(items: Vec<Vec<(&str, Plist)>>, settings: Vec<(&str, Plist)>) -> Vec<u8> {
        // Every value is put among the objects and named by its number,
        // as the archiver does.
        fn keep(objects: &mut Vec<Plist>, value: Plist) -> Plist {
            objects.push(value);
            Plist::Uid(objects.len() as u64 - 1)
        }
        fn dictionary(objects: &mut Vec<Plist>, pairs: Vec<(&str, Plist)>) -> Plist {
            let mut keys = Vec::new();
            let mut values = Vec::new();
            for (name, value) in pairs {
                keys.push(keep(objects, text(name)));
                values.push(match value {
                    Plist::Dict(inner) => {
                        let inner: Vec<(&str, Plist)> = inner
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.clone()))
                            .collect();
                        dictionary(objects, inner)
                    }
                    Plist::Date(time) => {
                        let seconds = time.unwrap_or(0) as f64 / 1000.0 - 978_307_200.0;
                        keep(objects, dict(&[("NS.time", Plist::Real(seconds))]))
                    }
                    // Already the number of a value kept before.
                    Plist::Uid(number) => Plist::Uid(number),
                    other => keep(objects, other),
                });
            }
            keep(
                objects,
                dict(&[
                    ("NS.keys", Plist::List(keys)),
                    ("NS.objects", Plist::List(values)),
                ]),
            )
        }
        let mut objects = vec![text("$null")];
        let members: Vec<Plist> = items
            .into_iter()
            .map(|item| dictionary(&mut objects, item))
            .collect();
        let list = keep(&mut objects, dict(&[("NS.objects", Plist::List(members))]));
        let settings = dictionary(&mut objects, settings);
        let root = dictionary(
            &mut objects,
            vec![("items", list), ("properties", settings)],
        );
        binary(&dict(&[
            ("$archiver", text("NSKeyedArchiver")),
            ("$objects", Plist::List(objects)),
            ("$top", dict(&[("root", root)])),
        ]))
    }

    #[test]
    fn a_list_gives_each_item_with_what_its_bookmark_says() {
        let file = made(&[
            (0x1004, B::Texts(&["Users", "ada", "Documents", "plan.txt"])),
            (0x1005, B::Longs(&[11, 22, 33, 44])),
            (0x1040, B::Date(MARCH_2001)),
            (0x2002, B::Text("/")),
            (0x2005, B::Url("file:///")),
            (0x2010, B::Text("Macintosh HD")),
            (0x2011, B::Text("0A1B2C3D-0000-1111-2222-333344445555")),
            (0x2012, B::Long(494_384_795_648)),
            (0x2013, B::Date(MARCH_2001 - 86_400.0)),
            (0x2030, B::Flag(true)),
            (0xc011, B::Text("ada")),
            (0xc012, B::Int(501)),
            (0xf017, B::Text("plan.txt")),
        ]);
        let stick = made(&[
            (0x1004, B::Texts(&["Volumes", "STICK", "notes.rtf"])),
            (0x2002, B::Text("/Volumes/STICK")),
            (0x2010, B::Text("STICK")),
        ]);
        let server = made(&[(0x1003, B::Url("smb://files.example.com/share"))]);
        let recent = archive(
            vec![
                vec![
                    ("Name", text("plan.txt")),
                    ("uuid", text("ITEM-1")),
                    ("visibility", Plist::Integer(0)),
                    ("Bookmark", Plist::Data(file)),
                    ("CustomItemProperties", dict(&[])),
                ],
                vec![
                    ("uuid", text("ITEM-2")),
                    ("visibility", Plist::Integer(1)),
                    ("Bookmark", Plist::Data(stick)),
                    (
                        "CustomItemProperties",
                        dict(&[
                            ("kLSSharedTagFileListItemPinned", Plist::Bool(true)),
                            (
                                "com.apple.LSSharedFileList.DateLastSeen",
                                Plist::Date(Some(MARCH_MS)),
                            ),
                        ]),
                    ),
                ],
                vec![
                    ("Name", text("share")),
                    ("uuid", text("ITEM-3")),
                    ("Bookmark", Plist::Data(server)),
                ],
                vec![
                    ("uuid", text("ITEM-4")),
                    ("Bookmark", Plist::Data(b"bookmark?".to_vec())),
                ],
                vec![("uuid", text("ITEM-5"))],
            ],
            vec![("com.apple.LSSharedFileList.MaxAmount", Plist::Integer(10))],
        );
        let own = archive(
            vec![],
            vec![(
                "com.apple.LSSharedFileList.AppIdentifier",
                text("com.example.Editor"),
            )],
        );
        let entries = RecentItems
            .parse(&[
                SourceFile::from_bytes(
                    format!("{FOLDER}/com.apple.LSSharedFileList.RecentDocuments.sfl4"),
                    recent,
                ),
                SourceFile::from_bytes(
                    format!("{FOLDER}/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.example.editor.sfl4"),
                    own,
                ),
                SourceFile::from_bytes(
                    format!("{FOLDER}/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.example.viewer.sfl3"),
                    b"not a list".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("recent_items", RecentItems.fields(), &entries);
        assert_eq!(entries.len(), 6);

        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["list"], "RecentDocuments");
        assert_eq!(first["list_app"], Value::Null);
        assert_eq!(first["list_limit"], 10);
        assert_eq!(first["position"], 0);
        assert_eq!(first["item_id"], "ITEM-1");
        assert_eq!(first["name"], "plan.txt");
        assert_eq!(first["path"], "/Users/ada/Documents/plan.txt");
        assert_eq!(first["display_name"], "plan.txt");
        assert_eq!(first["target_created"], MARCH_MS);
        assert_eq!(first["inode"], 44);
        assert_eq!(first["volume_name"], "Macintosh HD");
        assert_eq!(first["volume_path"], "/");
        assert_eq!(first["volume_url"], "file:///");
        assert_eq!(first["volume_uuid"], "0A1B2C3D-0000-1111-2222-333344445555");
        assert_eq!(first["volume_size"], 494_384_795_648i64);
        assert_eq!(first["volume_created"], MARCH_MS - 86_400_000);
        assert_eq!(first["volume_is_boot"], true);
        assert_eq!(first["bookmark_user"], "ada");
        assert_eq!(first["bookmark_uid"], 501);
        assert_eq!(first["hidden"], false);
        assert_eq!(first["error"], Value::Null);

        // A file on a volume that is not the Mac's own.
        let second = &entries[1];
        assert_eq!(second["path"], "/Volumes/STICK/notes.rtf");
        assert_eq!(second["volume_name"], "STICK");
        assert_eq!(second["name"], Value::Null);
        assert_eq!(second["hidden"], true);
        assert_eq!(second["pinned"], true);
        assert_eq!(second["last_seen"], MARCH_MS);

        // What is not a file has an address and no path.
        assert_eq!(entries[2]["url"], "smb://files.example.com/share");
        assert_eq!(entries[2]["path"], Value::Null);
        assert_eq!(entries[2]["position"], 2);

        // A bookmark that cannot be read, and an item with none, are said
        // and the item is still given.
        assert_eq!(entries[3]["item_id"], "ITEM-4");
        assert!(entries[3]["error"].is_string());
        assert_eq!(entries[4]["item_id"], "ITEM-5");
        assert_eq!(entries[4]["error"], "the item has no bookmark");

        // An application's list with nothing in it gives nothing; one
        // that is not a list is said, with whose it is.
        let bad = &entries[5];
        assert_eq!(bad["list"], "ApplicationRecentDocuments");
        assert_eq!(bad["list_app"], "com.example.viewer");
        assert!(bad["error"].is_string());
    }

    #[test]
    fn a_damaged_bookmark_is_refused_and_never_a_panic() {
        let whole = made(&[
            (0x1004, B::Texts(&["Users", "ada", "a.txt"])),
            (0x2010, B::Text("Macintosh HD")),
        ]);
        assert_eq!(
            bookmark(&whole).unwrap().path.as_deref(),
            Some("/Users/ada/a.txt")
        );
        for cut in 0..whole.len() {
            let _ = bookmark(&whole[..cut]);
        }
        let mut wild = whole.clone();
        for at in 64..wild.len() {
            wild[at] = 0xff;
            let _ = bookmark(&wild);
            wild[at] = whole[at];
        }
        assert!(bookmark(b"alis").is_err());
    }
}
