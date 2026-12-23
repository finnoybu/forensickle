//! Browser bookmarks: what a user chose to keep, in the folders they made.
//!
//! Chrome, Edge, Brave and Opera keep a profile's bookmarks in one JSON
//! file, `Bookmarks`, with the copy from before the last change beside it
//! as `Bookmarks.bak`. A bookmark removed since is still in the copy.
//! Firefox keeps them in `places.sqlite`, the database its history is in,
//! and writes a compressed copy of the whole tree into `bookmarkbackups`
//! every so often; a bookmark removed since is still in the older copies.
//! Safari keeps its bookmarks and its reading list in one property list,
//! `Bookmarks.plist`.
//!
//! One entry for each bookmark and each folder, from each file. Entry
//! fields:
//!   source, username, user_sid, browser, profile
//!   file_modified      when the file was last written, UTC epoch ms
//!   backup             true for `Bookmarks.bak` and Firefox's copies:
//!                      the bookmarks as they were, not as they are
//!   record             `bookmark`, `folder` or `separator`
//!   root               which of the browser's own top folders it is
//!                      under: `bookmark_bar`, `other`, `synced`, or
//!                      Firefox's `toolbar`, `menu`, `unfiled`, `mobile`,
//!                      or Safari's `bookmark_bar`, `menu`, `reading_list`
//!   folder             the folders it is in, outermost first, with
//!                      ` / ` between
//!   position           its place among what is in the same folder, from 0
//!   name, url
//!   date_added         when it was made, UTC epoch ms. Safari keeps it
//!                      for the reading list only
//!   date_modified      for a folder, when its contents last changed; for
//!                      a Firefox bookmark, when it was last changed
//!   date_last_used     when a Chromium bookmark was last opened from its
//!                      place in the bookmarks; empty if never. For
//!                      Safari, when a reading list item was last read
//!   visit_count        as Edge keeps it
//!   guid, bookmark_id  the browser's own identifiers for it
//!   error              why a file could not be read

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::{chromium_time, databases, firefox_time};
use crate::browser_data::browser_of;
use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct BrowserBookmarks;

const FIELDS: [&str; 20] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "file_modified",
    "backup",
    "record",
    "root",
    "folder",
    "position",
    "name",
    "url",
    "date_added",
    "date_modified",
    "date_last_used",
    "visit_count",
    "guid",
    "bookmark_id",
    "error",
];

/// Nothing a browser writes is nested deeper than this; deeper is damage.
const DEEPEST: usize = 64;
/// The most a compressed file is let to become.
const LARGEST: usize = 256 << 20;

/// The folder of the browser profile a file is in: the folder it is in,
/// or the one above for Firefox's folders of copies.
pub(crate) fn profile_of(path: &str) -> &str {
    let folder = path
        .rsplit_once(['\\', '/'])
        .map_or("", |(folder, _)| folder);
    let (above, last) = folder.rsplit_once(['\\', '/']).unwrap_or(("", folder));
    let last = last.to_ascii_lowercase();
    if matches!(
        last.as_str(),
        "bookmarkbackups" | "sessionstore-backups" | "sessions"
    ) {
        above.rsplit(['\\', '/']).next().unwrap_or(above)
    } else {
        folder.rsplit(['\\', '/']).next().unwrap_or(folder)
    }
}

fn begin(source: &SourceFile, backup: bool) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("browser".into(), json!(browser_of(&source.original_path)));
    entry.insert("profile".into(), json!(profile_of(&source.original_path)));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("backup".into(), json!(backup));
    entry
}

/// Undoes the compression Firefox puts on its JSON files: eight bytes
/// that say what it is, the size it will be, and one LZ4 block.
pub(crate) fn mozlz4(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.get(..8) != Some(b"mozLz40\0") {
        return Err("it does not begin as one of Firefox's compressed files".into());
    }
    let size = data
        .get(8..12)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .ok_or("it stops before saying how large it is")?;
    if size > LARGEST {
        return Err(format!(
            "it says it holds {size} bytes, which is not believed"
        ));
    }
    let cut = || "the compressed data is cut short".to_string();
    let block = &data[12..];
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut at = 0;
    // A run of a length too long for four bits goes on in the bytes after.
    let longer = |at: &mut usize, mut length: usize| -> Result<usize, String> {
        if length == 15 {
            loop {
                let more = *block.get(*at).ok_or_else(cut)?;
                *at += 1;
                length += more as usize;
                if more != 255 {
                    break;
                }
            }
        }
        Ok(length)
    };
    while at < block.len() {
        let token = block[at];
        at += 1;
        let literal = longer(&mut at, (token >> 4) as usize)?;
        let end = at.checked_add(literal).ok_or_else(cut)?;
        out.extend_from_slice(block.get(at..end).ok_or_else(cut)?);
        at = end;
        // The last run of a block is bytes alone.
        if at >= block.len() {
            break;
        }
        let back = u16::from_le_bytes([block[at], *block.get(at + 1).ok_or_else(cut)?]) as usize;
        at += 2;
        let length = longer(&mut at, (token & 0x0F) as usize)? + 4;
        if back == 0 || back > out.len() {
            return Err("the compressed data points before its own beginning".into());
        }
        if out.len() + length > size {
            return Err("the compressed data holds more than it says".into());
        }
        // A copy may run into what it is itself writing.
        let from = out.len() - back;
        for i in 0..length {
            out.push(out[from + i]);
        }
    }
    if out.len() != size {
        return Err(format!(
            "it says it holds {size} bytes and holds {}",
            out.len()
        ));
    }
    Ok(out)
}

/// A number a browser wrote as a number or as text.
fn number(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string)
}

/// Where in a tree an item is.
struct Place<'a> {
    root: &'a str,
    folders: &'a [String],
    position: Option<usize>,
}

/// One node of a Chromium bookmarks file and all under it.
fn chromium_node(
    source: &SourceFile,
    backup: bool,
    node: &Value,
    place: Place<'_>,
    depth: usize,
    entries: &mut Vec<Value>,
) {
    let Some(fields) = node.as_object() else {
        return;
    };
    if depth > DEEPEST {
        return;
    }
    let name = text(&node["name"]).unwrap_or_default();
    // Opera keeps several trees under one name, without a node of their
    // own: each is read as a tree under that name.
    let Some(kind) = node["type"].as_str() else {
        for (key, inner) in fields {
            if inner.is_object() {
                let root = format!("{}/{key}", place.root);
                let within = Place {
                    root: &root,
                    folders: &[],
                    position: None,
                };
                chromium_node(source, backup, inner, within, depth + 1, entries);
            }
        }
        return;
    };
    let mut entry = begin(source, backup);
    entry.insert(
        "record".into(),
        json!(if kind == "url" { "bookmark" } else { kind }),
    );
    entry.insert("root".into(), json!(place.root));
    entry.insert("folder".into(), json!(place.folders.join(" / ")));
    entry.insert("position".into(), json!(place.position));
    entry.insert("name".into(), json!(name));
    entry.insert("url".into(), json!(text(&node["url"])));
    for (field, key) in [
        ("date_added", "date_added"),
        ("date_modified", "date_modified"),
        ("date_last_used", "date_last_used"),
    ] {
        entry.insert(field.into(), json!(chromium_time(number(&node[key]))));
    }
    entry.insert("visit_count".into(), json!(number(&node["visit_count"])));
    entry.insert("guid".into(), json!(text(&node["guid"])));
    entry.insert("bookmark_id".into(), json!(number(&node["id"])));
    entries.push(Value::Object(entry));

    if let Some(children) = node["children"].as_array() {
        let mut folders = place.folders.to_vec();
        folders.push(name);
        for (position, child) in children.iter().enumerate() {
            let within = Place {
                root: place.root,
                folders: &folders,
                position: Some(position),
            };
            chromium_node(source, backup, child, within, depth + 1, entries);
        }
    }
}

fn chromium(
    source: &SourceFile,
    backup: bool,
    all: &Value,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let roots = all["roots"]
        .as_object()
        .ok_or("it has no bookmarks in it: no `roots`")?;
    for (root, node) in roots {
        let top = Place {
            root,
            folders: &[],
            position: None,
        };
        chromium_node(source, backup, node, top, 0, entries);
    }
    Ok(())
}

/// Firefox's names for its top folders, as the copies and the database
/// have them, said one way.
fn firefox_root(name: &str) -> Option<&'static str> {
    Some(match name {
        "bookmarksMenuFolder" | "menu________" => "menu",
        "toolbarFolder" | "toolbar_____" => "toolbar",
        "unfiledBookmarksFolder" | "unfiled_____" => "unfiled",
        "mobileFolder" | "mobile______" => "mobile",
        "tagsFolder" | "tags________" => "tags",
        "placesRoot" | "root________" => "root",
        _ => return None,
    })
}

/// One node of one of Firefox's copies and all under it.
fn firefox_node(
    source: &SourceFile,
    node: &Value,
    place: Place<'_>,
    depth: usize,
    entries: &mut Vec<Value>,
) {
    if !node.is_object() || depth > DEEPEST {
        return;
    }
    let name = text(&node["title"]).unwrap_or_default();
    let root = node["root"]
        .as_str()
        .and_then(firefox_root)
        .unwrap_or(place.root);
    let record = match node["type"].as_str().unwrap_or_default() {
        "text/x-moz-place" => "bookmark",
        "text/x-moz-place-container" => "folder",
        "text/x-moz-place-separator" => "separator",
        other => other,
    };
    // The folder everything is in is not one a user sees.
    if root != "root" {
        let mut entry = begin(source, true);
        entry.insert("record".into(), json!(record));
        entry.insert("root".into(), json!(root));
        entry.insert("folder".into(), json!(place.folders.join(" / ")));
        entry.insert("position".into(), json!(number(&node["index"])));
        entry.insert("name".into(), json!(name));
        entry.insert("url".into(), json!(text(&node["uri"])));
        entry.insert(
            "date_added".into(),
            json!(firefox_time(number(&node["dateAdded"]))),
        );
        entry.insert(
            "date_modified".into(),
            json!(firefox_time(number(&node["lastModified"]))),
        );
        entry.insert("guid".into(), json!(text(&node["guid"])));
        entry.insert("bookmark_id".into(), json!(number(&node["id"])));
        entries.push(Value::Object(entry));
    }
    if let Some(children) = node["children"].as_array() {
        let mut folders = place.folders.to_vec();
        // A top folder is the root, not a folder within it.
        if root != "root" && !node["root"].is_string() {
            folders.push(name);
        }
        for child in children {
            let within = Place {
                root,
                folders: &folders,
                position: None,
            };
            firefox_node(source, child, within, depth + 1, entries);
        }
    }
}

/// The bookmarks in Firefox's database, as they are now.
fn firefox_database(
    source: &SourceFile,
    database: &crate::sqlite::Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    if !database.has_table("moz_bookmarks") {
        return Ok(());
    }
    let mut urls: HashMap<i64, String> = HashMap::new();
    if database.has_table("moz_places") {
        database.rows("moz_places", &mut |id, row| {
            if let Some(url) = row.text("url") {
                urls.insert(row.integer("id").unwrap_or(id), url);
            }
            Ok(())
        })?;
    }
    struct Item {
        id: i64,
        kind: i64,
        place: Option<i64>,
        parent: i64,
        position: Option<i64>,
        title: String,
        added: Option<i64>,
        modified: Option<i64>,
        guid: Option<String>,
    }
    let mut items = Vec::new();
    database.rows("moz_bookmarks", &mut |id, row| {
        items.push(Item {
            id: row.integer("id").unwrap_or(id),
            kind: row.integer("type").unwrap_or(0),
            place: row.integer("fk"),
            parent: row.integer("parent").unwrap_or(0),
            position: row.integer("position"),
            title: row.text("title").unwrap_or_default(),
            added: row.integer("dateAdded"),
            modified: row.integer("lastModified"),
            guid: row.text("guid"),
        });
        Ok(())
    })?;
    let by_id: HashMap<i64, &Item> = items.iter().map(|item| (item.id, item)).collect();
    for item in &items {
        // Up through the folders it is in, to one of Firefox's own.
        let mut folders = Vec::new();
        let mut root = None;
        let mut at = by_id.get(&item.parent);
        let own = item.guid.as_deref().and_then(firefox_root);
        for _ in 0..DEEPEST {
            let Some(folder) = at else {
                break;
            };
            if let Some(named) = folder.guid.as_deref().and_then(firefox_root) {
                root = Some(named);
                break;
            }
            folders.push(folder.title.clone());
            at = by_id.get(&folder.parent);
        }
        if own == Some("root") {
            continue;
        }
        folders.reverse();
        let mut entry = begin(source, false);
        entry.insert(
            "record".into(),
            json!(match item.kind {
                1 => "bookmark",
                2 => "folder",
                3 => "separator",
                _ => "other",
            }),
        );
        entry.insert("root".into(), json!(own.or(root)));
        entry.insert("folder".into(), json!(folders.join(" / ")));
        entry.insert("position".into(), json!(item.position));
        entry.insert("name".into(), json!(item.title));
        entry.insert(
            "url".into(),
            json!(item.place.and_then(|place| urls.get(&place))),
        );
        entry.insert("date_added".into(), json!(firefox_time(item.added)));
        entry.insert("date_modified".into(), json!(firefox_time(item.modified)));
        entry.insert("guid".into(), json!(item.guid));
        entry.insert("bookmark_id".into(), json!(item.id));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for BrowserBookmarks {
    fn artifact_id(&self) -> &'static str {
        "browser_bookmarks"
    }
    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }
    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let named = |source: &SourceFile| {
            source
                .original_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let failed = |source: &SourceFile, backup: bool, why: String, entries: &mut Vec<Value>| {
            let mut entry = begin(source, backup);
            entry.insert("error".into(), json!(why));
            entries.push(Value::Object(entry));
        };
        for source in sources {
            let name = named(source);
            if name == "bookmarks.plist" && crate::safari_data::is_safari(source) {
                let new = || {
                    let mut entry = begin(source, false);
                    let profile = crate::browser_data::safari_profile(&source.original_path);
                    entry.insert("profile".into(), json!(profile));
                    entry
                };
                let before = entries.len();
                let done = bytes_of(source)
                    .map_err(|e| e.to_string())
                    .and_then(|data| crate::safari_data::bookmarks(&data, &new, &mut entries));
                if let Err(why) = done {
                    entries.truncate(before);
                    let mut entry = new();
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let copy = name.ends_with(".jsonlz4") || name.ends_with(".json");
            if name != "bookmarks" && name != "bookmarks.bak" && !copy {
                continue;
            }
            let backup = name != "bookmarks";
            let read = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    if name.ends_with(".jsonlz4") {
                        mozlz4(&data)
                    } else {
                        Ok(data)
                    }
                })
                .and_then(|data| {
                    serde_json::from_slice::<Value>(&data).map_err(|e| format!("not JSON: {e}"))
                });
            let before = entries.len();
            let done = read.and_then(|all| {
                if copy {
                    let top = Place {
                        root: "root",
                        folders: &[],
                        position: None,
                    };
                    firefox_node(source, &all, top, 0, &mut entries);
                    Ok(())
                } else {
                    chromium(source, backup, &all, &mut entries)
                }
            });
            if let Err(why) = done {
                entries.truncate(before);
                failed(source, backup, why, &mut entries);
            }
        }
        let places: Vec<SourceFile> = sources
            .iter()
            .filter(|source| named(source).starts_with("places.sqlite"))
            .cloned()
            .collect();
        for (source, opened) in databases(&places)? {
            let before = entries.len();
            let done =
                opened.and_then(|database| firefox_database(source, &database, &mut entries));
            if let Err(why) = done {
                entries.truncate(before);
                failed(source, false, why, &mut entries);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::assert_declared_fields;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    const MARCH_MS: i64 = 1_709_251_200_000;
    const CHROME_MARCH: i64 = (MARCH_MS + 11_644_473_600_000) * 1000;
    const CHROME: &str = r"C:\Users\ada\AppData\Local\Google\Chrome\User Data\Profile 2";
    const FIREFOX: &str = r"C:\Users\ada\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default";

    /// Firefox's compression of `data`, with a run copied from what came
    /// before so that more than plain bytes is read back.
    pub(crate) fn compressed(data: &[u8]) -> Vec<u8> {
        let mut out = b"mozLz40\0".to_vec();
        let repeated = b"abcabcabcabcabcabcabcabcabc";
        let mut whole = repeated.to_vec();
        whole.extend_from_slice(data);
        out.extend((whole.len() as u32).to_le_bytes());
        // "abc", then 24 more bytes copied from three back: a copy that
        // runs into what it is writing, and a length that goes on.
        out.push(0x3F);
        out.extend(b"abc");
        out.extend(3u16.to_le_bytes());
        out.push(24 - 4 - 15);
        // The rest as bytes alone, in runs of at most 300.
        for run in data.chunks(300) {
            out.push(0xF0);
            let mut left = run.len() - 15;
            while left >= 255 {
                out.push(255);
                left -= 255;
            }
            out.push(left as u8);
            out.extend(run);
            if run.len() == 300 && run.as_ptr_range().end != data.as_ptr_range().end {
                // A copy of four bytes from four back, to end the run.
                out.extend(4u16.to_le_bytes());
            }
        }
        let _ = repeated;
        out
    }

    #[test]
    fn firefoxs_compression_is_undone_and_damage_is_said() {
        let text = b"0123456789abcdefghij".repeat(40);
        let mut expected = b"abcabcabcabcabcabcabcabcabc".to_vec();
        // The runs between are joined by a copy of the four bytes before.
        for (number, run) in text.chunks(300).enumerate() {
            expected.extend(run);
            if run.len() == 300 && (number + 1) * 300 != text.len() {
                let end = expected.len();
                let copy = expected[end - 4..].to_vec();
                expected.extend(copy);
            }
        }
        let mut file = compressed(&text);
        let size = expected.len() as u32;
        file[8..12].copy_from_slice(&size.to_le_bytes());
        assert_eq!(mozlz4(&file).unwrap(), expected);

        assert!(mozlz4(b"something else").is_err());
        assert!(mozlz4(b"mozLz40\0").is_err());
        for cut in 0..file.len() {
            assert!(mozlz4(&file[..cut]).is_err(), "cut at {cut}");
        }
        for place in 8..file.len() {
            let mut changed = file.clone();
            changed[place] ^= 0xFF;
            let _ = mozlz4(&changed);
        }
    }

    fn chromium_file() -> Value {
        json!({"checksum": "x", "version": 1, "roots": {
            "bookmark_bar": {"type": "folder", "name": "Bookmarks bar", "id": "1", "guid": "bar",
                "date_added": CHROME_MARCH.to_string(), "date_modified": (CHROME_MARCH + 5_000_000).to_string(),
                "children": [
                    {"type": "url", "name": "Mail", "url": "https://mail.example/", "id": "5", "guid": "g5",
                     "date_added": (CHROME_MARCH + 1_000_000).to_string(), "date_last_used": (CHROME_MARCH + 9_000_000).to_string()},
                    {"type": "folder", "name": "Work", "id": "6", "guid": "g6", "date_added": CHROME_MARCH.to_string(),
                     "children": [
                        {"type": "url", "name": "Tickets", "url": "https://tickets.example/", "id": "7", "guid": "g7",
                         "date_added": CHROME_MARCH.to_string(), "date_last_used": "0", "visit_count": 12}]}]},
            "other": {"type": "folder", "name": "Other bookmarks", "id": "2", "children": []},
            "custom_root": {"trash": {"type": "folder", "name": "Trash", "id": "9", "children": [
                {"type": "url", "name": "Gone", "url": "https://gone.example/", "id": "10"}]}},
            "sync_transaction_version": "3"
        }})
    }

    fn file(path: String, content: &Value) -> SourceFile {
        let mut source = SourceFile::from_bytes(path, content.to_string().into_bytes());
        source.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        source.modified = Some(MARCH_MS + 60_000);
        source
    }

    #[test]
    fn a_chromium_file_gives_each_bookmark_and_folder_with_where_it_is() {
        let sources = [
            file(format!(r"{CHROME}\Bookmarks"), &chromium_file()),
            file(
                format!(r"{CHROME}\Bookmarks.bak"),
                &json!({"roots": {"other": {"type": "folder", "name": "Other bookmarks", "children": [
                    {"type": "url", "name": "Removed since", "url": "https://old.example/"}]}}}),
            ),
            // Not a bookmarks file, though it is with them.
            file(format!(r"{CHROME}\Preferences"), &json!({})),
        ];
        let entries = BrowserBookmarks.parse(&sources).unwrap();
        assert_declared_fields("browser_bookmarks", &FIELDS, &entries);
        let said: Vec<(&str, &str, &str, &str)> = entries
            .iter()
            .map(|e| {
                (
                    e["record"].as_str().unwrap(),
                    e["root"].as_str().unwrap(),
                    e["folder"].as_str().unwrap(),
                    e["name"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("folder", "bookmark_bar", "", "Bookmarks bar"),
                ("bookmark", "bookmark_bar", "Bookmarks bar", "Mail"),
                ("folder", "bookmark_bar", "Bookmarks bar", "Work"),
                (
                    "bookmark",
                    "bookmark_bar",
                    "Bookmarks bar / Work",
                    "Tickets"
                ),
                ("folder", "custom_root/trash", "", "Trash"),
                ("bookmark", "custom_root/trash", "Trash", "Gone"),
                ("folder", "other", "", "Other bookmarks"),
                ("folder", "other", "", "Other bookmarks"),
                ("bookmark", "other", "Other bookmarks", "Removed since"),
            ]
        );
        let mail = &entries[1];
        assert_eq!(mail["username"], "ada");
        assert_eq!(mail["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(mail["browser"], "chrome");
        assert_eq!(mail["profile"], "Profile 2");
        assert_eq!(mail["file_modified"], MARCH_MS + 60_000);
        assert_eq!(mail["backup"], false);
        assert_eq!(mail["position"], 0);
        assert_eq!(mail["url"], "https://mail.example/");
        assert_eq!(mail["date_added"], MARCH_MS + 1000);
        assert_eq!(mail["date_last_used"], MARCH_MS + 9000);
        assert_eq!(mail["guid"], "g5");
        assert_eq!(mail["bookmark_id"], 5);
        assert_eq!(entries[0]["date_modified"], MARCH_MS + 5000);
        // Never opened from the bookmarks.
        assert!(entries[3]["date_last_used"].is_null());
        assert_eq!(entries[3]["visit_count"], 12);
        assert_eq!(entries[3]["position"], 0);
        assert_eq!(entries[8]["backup"], true);
    }

    #[test]
    fn firefoxs_database_and_its_copies_are_both_read() {
        let copy = json!({"guid": "root________", "title": "", "id": 1, "root": "placesRoot",
            "type": "text/x-moz-place-container", "children": [
            {"guid": "toolbar_____", "title": "toolbar", "id": 3, "index": 1, "root": "toolbarFolder",
             "type": "text/x-moz-place-container", "dateAdded": MARCH_MS * 1000, "children": [
                {"guid": "aaa", "title": "News", "id": 8, "index": 0, "type": "text/x-moz-place",
                 "uri": "https://news.example/", "dateAdded": MARCH_MS * 1000, "lastModified": (MARCH_MS + 2000) * 1000},
                {"guid": "bbb", "title": "Reading", "id": 9, "index": 1, "type": "text/x-moz-place-container", "children": [
                    {"guid": "ccc", "title": "Long read", "id": 10, "index": 0, "type": "text/x-moz-place",
                     "uri": "https://long.example/"}]}]}]});
        let mut backup = SourceFile::from_bytes(
            format!(r"{FIREFOX}\bookmarkbackups\bookmarks-2024-03-01_3_abc=.jsonlz4"),
            {
                let text = copy.to_string().into_bytes();
                let mut out = b"mozLz40\0".to_vec();
                out.extend((text.len() as u32).to_le_bytes());
                out.push(0xF0);
                let mut left = text.len() - 15;
                while left >= 255 {
                    out.push(255);
                    left -= 255;
                }
                out.push(left as u8);
                out.extend(text);
                out
            },
        );
        backup.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        let text = |text: &str| V::Text(text.to_string());
        let places = database(&[
            (
                "moz_places",
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR)",
                vec![(4, vec![V::Null, text("https://news.example/")])],
            ),
            (
                "moz_bookmarks",
                "CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, \
                 position INTEGER, title LONGVARCHAR, dateAdded INTEGER, lastModified INTEGER, guid TEXT)",
                vec![
                    (1, vec![V::Null, V::Integer(2), V::Null, V::Integer(0), V::Integer(0), text(""), V::Null, V::Null, text("root________")]),
                    (3, vec![V::Null, V::Integer(2), V::Null, V::Integer(1), V::Integer(1), text("toolbar"), V::Null, V::Null, text("toolbar_____")]),
                    (7, vec![V::Null, V::Integer(2), V::Null, V::Integer(3), V::Integer(0), text("Daily"), V::Null, V::Null, text("ddd")]),
                    (8, vec![V::Null, V::Integer(1), V::Integer(4), V::Integer(7), V::Integer(2), text("News"),
                             V::Integer(MARCH_MS * 1000), V::Integer((MARCH_MS + 2000) * 1000), text("aaa")]),
                ],
            ),
        ]);
        let sources = [
            backup,
            SourceFile::from_bytes(format!(r"{FIREFOX}\places.sqlite"), places),
            SourceFile::from_bytes(
                format!(r"{FIREFOX}\bookmarkbackups\bookmarks-2024-02-01_1_x=.jsonlz4"),
                b"mozLz40\0\x05\0\0\0\x10".to_vec(),
            ),
        ];
        let entries = BrowserBookmarks.parse(&sources).unwrap();
        assert_declared_fields("browser_bookmarks", &FIELDS, &entries);
        assert_eq!(entries.len(), 8, "{entries:#?}");

        // The copy: the toolbar, a bookmark on it, a folder, one within.
        let news = &entries[1];
        assert_eq!(news["browser"], "firefox");
        assert_eq!(news["profile"], "ab12cd34.default");
        assert_eq!(news["backup"], true);
        assert_eq!(entries[0]["record"], "folder");
        assert_eq!(entries[0]["root"], "toolbar");
        assert_eq!(entries[0]["folder"], "");
        assert_eq!(
            (
                &news["record"],
                &news["root"],
                &news["folder"],
                &news["position"]
            ),
            (&json!("bookmark"), &json!("toolbar"), &json!(""), &json!(0))
        );
        assert_eq!(news["url"], "https://news.example/");
        assert_eq!(news["date_added"], MARCH_MS);
        assert_eq!(news["date_modified"], MARCH_MS + 2000);
        assert_eq!(entries[3]["name"], "Long read");
        assert_eq!(entries[3]["folder"], "Reading");

        // A copy that cannot be read says so.
        assert!(entries[4]["error"].is_string());
        assert_eq!(entries[4]["backup"], true);

        // The database: as it is now, the bookmark moved into a folder.
        let toolbar = &entries[5];
        assert_eq!(
            (&toolbar["record"], &toolbar["root"]),
            (&json!("folder"), &json!("toolbar"))
        );
        assert_eq!(entries[6]["name"], "Daily");
        let now = &entries[7];
        assert_eq!(now["backup"], false);
        assert_eq!(now["record"], "bookmark");
        assert_eq!(now["root"], "toolbar");
        assert_eq!(now["folder"], "Daily");
        assert_eq!(now["position"], 2);
        assert_eq!(now["url"], "https://news.example/");
        assert_eq!(now["date_added"], MARCH_MS);
        assert_eq!(now["bookmark_id"], 8);
    }

    #[test]
    fn what_is_not_a_bookmarks_file_is_said_and_never_a_panic() {
        let entries = BrowserBookmarks
            .parse(&[
                SourceFile::from_bytes(format!(r"{CHROME}\Bookmarks"), b"{not json".to_vec()),
                file(format!(r"{CHROME}\Bookmarks.bak"), &json!({"no": "roots"})),
                SourceFile::from_bytes(
                    format!(r"{FIREFOX}\places.sqlite"),
                    b"nor a database".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("browser_bookmarks", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().all(|e| e["error"].is_string()));

        // Nested past any sense, and of the wrong kinds throughout.
        let mut deep = json!({"type": "url", "name": 7, "url": [], "children": "none"});
        for _ in 0..200 {
            deep = json!({"type": "folder", "name": "in", "children": [deep, 5, null]});
        }
        let whole = json!({"roots": {"bookmark_bar": deep, "other": 5}}).to_string();
        for cut in (0..whole.len()).step_by(97) {
            let source = SourceFile::from_bytes(
                format!(r"{CHROME}\Bookmarks"),
                whole.as_bytes()[..cut].to_vec(),
            );
            let _ = BrowserBookmarks.parse(&[source]);
        }
        let entries = BrowserBookmarks
            .parse(&[SourceFile::from_bytes(
                format!(r"{CHROME}\Bookmarks"),
                whole.into_bytes(),
            )])
            .unwrap();
        assert!(entries.len() <= DEEPEST + 2);
    }
}
